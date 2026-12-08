"""
OpenWhisper: Unjailbroken Kindle Whispersync (PDOC/EBOK) & Send-to-Kindle client.

Uses Amazon's Kindle-for-iOS PKCE OAuth flow (via `audible` for ADP request signing)
to list Kindle documents, read/write Whispersync Sidecar reading positions, and
reuse the same ADP credential with `stkclient` for Send-to-Kindle delivery.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse

import audible
import httpx

logger = logging.getLogger("openwhisper")

KINDLE_DEVICE_TYPE = "AGZZ1ST63LKBW"
KINDLE_APP_NAME = "Kindle for iOS"
KINDLE_APP_VERSION = "6.38.0.100"
KINDLE_SW_VERSION = "1184366692"

SYNC_METADATA_URL = "https://todo-ta-g7g.amazon.com/FionaTodoListProxy/syncMetaData"
SIDECAR_URL = "https://cde-ta-g7g.amazon.com/FionaCDEServiceEngine/sidecar"
DOWNLOAD_CONTENT_URL = "https://cde-ta-g7g.amazon.com/FionaCDEServiceEngine/FSDownloadContent"


# ---------------------------------------------------------------------------
# Kindle PKCE OAuth & Device Registration
# ---------------------------------------------------------------------------

def build_kindle_oauth(locale: str = "us") -> Dict[str, str]:
    """Generate a PKCE OAuth context and Amazon sign-in URL for Kindle for iOS."""
    domain = "com" if locale == "us" else locale
    serial = uuid.uuid4().hex.upper()
    client_id = (serial.encode("ascii") + b"#" + KINDLE_DEVICE_TYPE.encode("ascii")).hex()
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    oauth_params = {
        "openid.return_to": f"https://www.amazon.{domain}/ap/maplanding",
        "openid.assoc_handle": f"amzn_kindle_for_ios_{locale}",
        "openid.identity": "http://specs.openid.net/auth/2.0/identifier_select",
        "pageId": "amzn_kindle_for_ios_branded",
        "accountStatusPolicy": "P1",
        "openid.claimed_id": "http://specs.openid.net/auth/2.0/identifier_select",
        "openid.mode": "checkid_setup",
        "openid.ns.oa2": "http://www.amazon.com/ap/ext/oauth/2",
        "openid.oa2.client_id": f"device:{client_id}",
        "openid.ns.pape": "http://specs.openid.net/extensions/pape/1.0",
        "openid.oa2.response_type": "code",
        "openid.oa2.code_challenge": challenge,
        "openid.oa2.code_challenge_method": "S256",
        "openid.ns": "http://specs.openid.net/auth/2.0",
        "openid.pape.max_auth_age": 0,
        "openid.oa2.scope": "device_auth_access",
    }
    return {
        "locale": locale,
        "domain": domain,
        "serial": serial,
        "client_id": client_id,
        "verifier": verifier,
        "signin_url": f"https://www.amazon.{domain}/ap/signin?{urlencode(oauth_params)}",
    }


def extract_auth_code(redirect_url: str) -> str:
    """Extract `openid.oa2.authorization_code` from the `/ap/maplanding` redirect URL."""
    qs = parse_qs(urlparse(redirect_url.strip()).query)
    codes = qs.get("openid.oa2.authorization_code")
    if not codes:
        raise ValueError("Could not find openid.oa2.authorization_code in redirect URL.")
    return codes[0]


def register_kindle_device(
    oauth_ctx: Dict[str, str],
    auth_code: str,
    device_label: str = "OpenWhisper",
) -> Dict[str, Any]:
    """Exchange the PKCE authorization code for Kindle ADP credentials."""
    body = {
        "requested_token_type": [
            "bearer",
            "mac_dms",
            "website_cookies",
            "store_authentication_cookie",
        ],
        "cookies": {"website_cookies": [], "domain": f".amazon.{oauth_ctx['domain']}"},
        "registration_data": {
            "domain": "Device",
            "app_version": KINDLE_APP_VERSION,
            "device_serial": oauth_ctx["serial"],
            "device_type": KINDLE_DEVICE_TYPE,
            "device_name": f"%FIRST_NAME%%FIRST_NAME_POSSESSIVE_STRING%%DUPE_STRATEGY_1ST%{device_label}",
            "os_version": "14.4",
            "software_version": KINDLE_SW_VERSION,
            "device_model": "iPhone",
            "app_name": KINDLE_APP_NAME,
        },
        "auth_data": {
            "client_id": oauth_ctx["client_id"],
            "authorization_code": auth_code,
            "code_verifier": oauth_ctx["verifier"],
            "code_algorithm": "SHA-256",
            "client_domain": "DeviceLegacy",
        },
        "requested_extensions": ["device_info", "customer_info"],
    }
    resp = httpx.post(
        f"https://api.amazon.{oauth_ctx['domain']}/auth/register", json=body, timeout=20.0
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Amazon registration failed (HTTP {resp.status_code}): {resp.text[:400]}")

    succ = resp.json()["response"]["success"]
    tokens = succ["tokens"]
    cookies_dict: Dict[str, str] = {}
    for c in tokens.get("website_cookies", []):
        if isinstance(c, dict) and "Name" in c and "Value" in c:
            cookies_dict[c["Name"]] = c["Value"].replace('"', "")

    return {
        "adp_token": tokens["mac_dms"]["adp_token"],
        "device_private_key": tokens["mac_dms"]["device_private_key"],
        "access_token": tokens["bearer"]["access_token"],
        "refresh_token": tokens["bearer"]["refresh_token"],
        "expires": datetime.now(timezone.utc).timestamp() + int(tokens["bearer"]["expires_in"]),
        "website_cookies": cookies_dict,
        "store_authentication_cookie": tokens.get("store_authentication_cookie"),
        "device_info": succ["extensions"]["device_info"],
        "customer_info": succ["extensions"]["customer_info"],
        "locale_code": oauth_ctx["locale"],
    }


def authenticator_from_json(
    auth_json_str: str,
    on_token_refresh: Optional[Callable[[str], None]] = None,
) -> audible.Authenticator:
    """Build an RSA-SHA256 ADP request signer from stored Kindle auth JSON."""
    data = json.loads(auth_json_str)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(data, tf)
        tmp_path = tf.name
    try:
        auth = audible.Authenticator.from_file(tmp_path, encryption=False)
        if auth.access_token_expired:
            auth.refresh_access_token()
            auth.to_file(tmp_path, encryption=False)
            refreshed = Path(tmp_path).read_text(encoding="utf-8")
            if on_token_refresh:
                on_token_refresh(refreshed)
        return auth
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def deregister_kindle_device(auth_json_str: str) -> None:
    """Deregister the virtual Kindle device from the user's Amazon account."""
    try:
        auth = authenticator_from_json(auth_json_str)
        auth.deregister_device()
    except Exception as exc:
        logger.warning(f"Kindle deregister warning: {exc}")


def stk_client_from_auth(auth_json_str: str):
    """Build an `stkclient.Client` directly from the same Kindle ADP credential."""
    import stkclient
    from stkclient.model import DeviceInfo

    kd = json.loads(auth_json_str)
    di = DeviceInfo(
        device_private_key=kd["device_private_key"],
        adp_token=kd["adp_token"],
        device_type=kd["device_info"]["device_type"],
        device_serial_number=kd["device_info"]["device_serial_number"],
        account_pool=kd.get("customer_info", {}).get("account_pool", "Amazon"),
        user_directed_id=kd.get("customer_info", {}).get("user_id", ""),
        user_device_name=kd["device_info"].get("device_name", "Kindle"),
        home_region=kd.get("customer_info", {}).get("home_region", "NA"),
    )
    return stkclient.Client(di)


# ---------------------------------------------------------------------------
# Kindle Whispersync (PDOC / EBOK) API
# ---------------------------------------------------------------------------

def list_pdocs(
    auth_json_str: str,
    on_token_refresh: Optional[Callable[[str], None]] = None,
) -> List[Dict[str, str]]:
    """List personal documents (PDOC) and Kindle books (EBOK) in the user's library."""
    auth = authenticator_from_json(auth_json_str, on_token_refresh=on_token_refresh)
    with httpx.Client(auth=auth, timeout=20.0) as client:
        resp = client.get(SYNC_METADATA_URL, params={"item_count": 1000})
    if resp.status_code != 200:
        raise RuntimeError(f"syncMetaData HTTP {resp.status_code}")

    root = ET.fromstring(resp.text)
    items: List[Dict[str, str]] = []
    for node in root.findall(".//meta_data"):
        ctype = (node.findtext("cde_contenttype") or "").strip()
        if ctype not in ("PDOC", "EBOK"):
            continue
        asin = (node.findtext("ASIN") or "").strip()
        title = (node.findtext("title") or "").strip()
        if asin and title:
            items.append({"asin": asin, "title": title, "type": ctype})
    return items


def get_kindle_sidecar(
    auth_json_str: str,
    asin: str,
    content_type: str = "PDOC",
    on_token_refresh: Optional[Callable[[str], None]] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch the latest Whispersync reading position (`kindle.most_recent_read` / `kindle.lpr`)."""
    auth = authenticator_from_json(auth_json_str, on_token_refresh=on_token_refresh)
    with httpx.Client(auth=auth, timeout=15.0) as client:
        resp = client.get(SIDECAR_URL, params={"type": content_type, "key": asin})
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise RuntimeError(f"Kindle sidecar GET HTTP {resp.status_code}")

    data = resp.json()
    payload = data.get("payload", {})
    records = payload.get("records", [])
    mrr = next((r for r in records if r.get("type") == "kindle.most_recent_read"), None)
    lpr = next((r for r in records if r.get("type") == "kindle.lpr"), None)
    rec = mrr or lpr
    if not rec:
        return None

    return {
        "location": int(rec.get("location", 0)),
        "guid": payload.get("guid", ""),
        "sync_token": payload.get("syncToken", ""),
        "timestamp_ms": _parse_kindle_time_ms(rec.get("creationTime", "")),
        "type": payload.get("type", content_type),
    }


def set_kindle_sidecar(
    auth_json_str: str,
    asin: str,
    guid: str,
    pos: int,
    content_type: str = "PDOC",
    on_token_refresh: Optional[Callable[[str], None]] = None,
) -> None:
    """Push a new reading position to Amazon's Whispersync Sidecar endpoint."""
    auth = authenticator_from_json(auth_json_str, on_token_refresh=on_token_refresh)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    guid_attr = f' guid="{guid}"' if guid else ""
    body = (
        '<?xml version="1.0" encoding="UTF-8" ?>'
        f'<annotations timestamp="{ts}" version="1.0">'
        f'<book{guid_attr} key="{asin}" type="{content_type}" version="0" format="YJBinary">'
        f'<last_read begin="{pos}" pos="{pos}" state="" timestamp="{ts}"/>'
        "</book></annotations>"
    )
    with httpx.Client(auth=auth, timeout=15.0) as client:
        resp = client.post(
            SIDECAR_URL,
            content=body.encode("utf-8"),
            headers={"Content-Type": "application/x-octet-stream"},
        )
    if resp.status_code != 200:
        raise RuntimeError(f"Kindle sidecar POST HTTP {resp.status_code}: {resp.text[:200]}")



def get_pdoc_exact_length(
    auth_json_str: str,
    asin: str,
    content_type: str = "PDOC",
    on_token_refresh: Optional[Callable[[str], None]] = None,
) -> Optional[int]:
    """Fetch the first 64 KB MOBI/KF8 header from FSDownloadContent and return Amazon's exact text_length."""
    import struct

    auth = authenticator_from_json(auth_json_str, on_token_refresh=on_token_refresh)
    try:
        with httpx.Client(auth=auth, timeout=20.0, follow_redirects=True) as client:
            resp = client.get(
                DOWNLOAD_CONTENT_URL,
                params={"type": content_type, "key": asin},
                headers={"Range": "bytes=0-65535"},
            )
            if resp.status_code not in (200, 206) or len(resp.content) < 96:
                return None
            data = resp.content
            if data[60:68] != b"BOOKMOBI":
                return None
            num_records = struct.unpack(">H", data[76:78])[0]
            if num_records < 1:
                return None
            rec0_off = struct.unpack(">I", data[78:82])[0]
            if rec0_off + 24 > len(data):
                return None
            text_length = struct.unpack(">I", data[rec0_off + 4 : rec0_off + 8])[0]
            # Check EXTH 121 (KF8 boundary record) for joint MOBI6+KF8 Send-to-Kindle files
            if rec0_off + 132 <= len(data) and data[rec0_off + 16 : rec0_off + 20] == b"MOBI":
                mobi_hdr_len = struct.unpack(">I", data[rec0_off + 20 : rec0_off + 24])[0]
                exth_flags = struct.unpack(">I", data[rec0_off + 128 : rec0_off + 132])[0]
                if exth_flags & 0x40:
                    exth_off = rec0_off + 16 + mobi_hdr_len
                    if exth_off + 12 <= len(data) and data[exth_off : exth_off + 4] == b"EXTH":
                        exth_count = struct.unpack(">I", data[exth_off + 8 : exth_off + 12])[0]
                        pos = exth_off + 12
                        kf8_rec_idx = None
                        for _ in range(exth_count):
                            if pos + 8 > len(data):
                                break
                            rtype, rlen = struct.unpack(">II", data[pos : pos + 8])
                            if rtype == 121 and rlen >= 12 and pos + 12 <= len(data):
                                kf8_rec_idx = struct.unpack(">I", data[pos + 8 : pos + 12])[0]
                                break
                            pos += max(8, rlen)
                        if kf8_rec_idx is not None and kf8_rec_idx < num_records:
                            entry_off = 78 + kf8_rec_idx * 8
                            if entry_off + 4 <= len(data):
                                kf8_off = struct.unpack(">I", data[entry_off : entry_off + 4])[0]
                                if kf8_off > 0:
                                    r2 = client.get(
                                        DOWNLOAD_CONTENT_URL,
                                        params={"type": content_type, "key": asin},
                                        headers={"Range": f"bytes={kf8_off}-{kf8_off + 64}"},
                                    )
                                    if r2.status_code in (200, 206) and len(r2.content) >= 8:
                                        kf8_len = struct.unpack(">I", r2.content[4:8])[0]
                                        if kf8_len > 0:
                                            return kf8_len
            return text_length if text_length > 0 else None
    except Exception as exc:
        logger.warning(f"FSDownloadContent exact length fetch failed for {asin}: {exc}")
        return None


def _parse_kindle_time_ms(ts_str: str) -> int:
    if not ts_str:
        return int(time.time() * 1000)
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(ts_str.strip(), fmt).replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            continue
    return int(time.time() * 1000)


# ---------------------------------------------------------------------------
# EPUB Spine Helper (for mapping Kindle character location <-> 0..1 progress)
# ---------------------------------------------------------------------------

def inspect_epub_spine(epub_path: str) -> Tuple[int, List[Tuple[str, int]]]:
    """Return `(kindle_total_pos, [(href, char_len), ...])` for an EPUB.

    Amazon Send-to-Kindle converts EPUBs to KF8/KFX where `pos` tracks visible text plus ~45 bytes
    of internal markup/aid overhead per block element (`<p>`, `<div>`, headings, `<li>`).
    """
    if not epub_path or not os.path.exists(epub_path):
        return 450000, []
    try:
        with zipfile.ZipFile(epub_path, "r") as zf:
            container_xml = zf.read("META-INF/container.xml")
            c_root = ET.fromstring(container_xml)
            rf = c_root.find(".//{*}rootfile")
            if rf is None:
                return 450000, []
            opf_path = rf.attrib.get("full-path", "")
            opf_dir = os.path.dirname(opf_path)
            opf_root = ET.fromstring(zf.read(opf_path))

            manifest: Dict[str, str] = {}
            for item in opf_root.findall(".//{*}manifest/{*}item"):
                iid = item.attrib.get("id")
                href = item.attrib.get("href")
                if iid and href:
                    manifest[iid] = href

            spine_items: List[Tuple[str, int]] = []
            text_total = 0
            block_count = 0
            for iref in opf_root.findall(".//{*}spine/{*}itemref"):
                idref = iref.attrib.get("idref")
                href = manifest.get(idref or "")
                if not href:
                    continue
                full_href = f"{opf_dir}/{href}".lstrip("/") if opf_dir else href
                try:
                    raw = zf.read(full_href).decode("utf-8", errors="ignore")
                    m = re.search(r"<body[^>]*>(.*)</body>", raw, re.S | re.I)
                    body = m.group(1) if m else raw
                    block_count += len(re.findall(r"<(?:p|div|h[1-6]|li)\b", body, re.I))
                    text_len = max(1, len(re.sub(r"<[^>]+>", "", body)))
                except KeyError:
                    text_len = 1000
                spine_items.append((href, text_len))
                text_total += text_len
            kindle_total_pos = max(text_total + 45 * block_count, 10000)
            return kindle_total_pos, spine_items
    except Exception as exc:
        logger.warning(f"EPUB spine inspection failed for {epub_path}: {exc}")
        return 450000, []
