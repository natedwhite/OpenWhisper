"""Bidirectional progress sync engine: Stock Kindle (Whispersync PDOC) <-> Storyteller <-> KOSync."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse

import audible
import httpx

import sync_store

logger = logging.getLogger("kindle_sync")

KINDLE_DEVICE_TYPE = "AGZZ1ST63LKBW"
KINDLE_APP_NAME = "Kindle for iOS"
KINDLE_APP_VERSION = "6.38.0.100"
KINDLE_SW_VERSION = "1184366692"

SYNC_METADATA_URL = "https://todo-ta-g7g.amazon.com/FionaTodoListProxy/syncMetaData"
SIDECAR_URL = "https://cde-ta-g7g.amazon.com/FionaCDEServiceEngine/sidecar"

STORYTELLER_INTERNAL_URL = os.getenv("STORYTELLER_INTERNAL_URL", "http://storyteller:8001").rstrip("/")
STORYTELLER_DB_PATH = os.getenv("STORYTELLER_DB_PATH", "/data/storyteller.db")
KOSYNC_INTERNAL_URL = os.getenv("KOSYNC_INTERNAL_URL", "http://koreader-sync:17200").rstrip("/")
STORYTELLER_ASSETS_DIR = os.getenv("STORYTELLER_ASSETS_DIR", "/data/assets")

DEADBAND = 0.004  # Ignore < 0.4% rounding drift


# ---------------------------------------------------------------------------
# Kindle PKCE OAuth & Device Registration
# ---------------------------------------------------------------------------

def build_kindle_oauth(locale: str = "us") -> Dict[str, str]:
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
    qs = parse_qs(urlparse(redirect_url.strip()).query)
    codes = qs.get("openid.oa2.authorization_code")
    if not codes:
        raise ValueError("Could not find openid.oa2.authorization_code in the pasted URL.")
    return codes[0]


def register_kindle_device(oauth_ctx: Dict[str, str], auth_code: str) -> Dict[str, Any]:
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
            "device_name": "%FIRST_NAME%%FIRST_NAME_POSSESSIVE_STRING%%DUPE_STRATEGY_1ST%LibrarySync",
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


def _authenticator_from_json(user_key: str, auth_json_str: str) -> audible.Authenticator:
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
            sync_store.upsert_user_account(user_key, kindle_auth_json=refreshed)
        return auth
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def deregister_kindle_device(user_key: str, auth_json_str: str) -> None:
    try:
        auth = _authenticator_from_json(user_key, auth_json_str)
        auth.deregister_device()
    except Exception as exc:
        logger.warning(f"Kindle deregister warning for {user_key}: {exc}")


# ---------------------------------------------------------------------------
# Kindle Whispersync (PDOC) API
# ---------------------------------------------------------------------------

def list_pdocs(user_key: str, auth_json_str: str) -> List[Dict[str, str]]:
    auth = _authenticator_from_json(user_key, auth_json_str)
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
    user_key: str, auth_json_str: str, asin: str, content_type: str = "PDOC"
) -> Optional[Dict[str, Any]]:
    auth = _authenticator_from_json(user_key, auth_json_str)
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

    loc_val = int(rec.get("location", 0))
    ts_ms = _parse_kindle_time_ms(rec.get("creationTime", ""))
    return {
        "location": loc_val,
        "guid": payload.get("guid", ""),
        "sync_token": payload.get("syncToken", ""),
        "timestamp_ms": ts_ms,
        "type": payload.get("type", content_type),
    }


def set_kindle_sidecar(
    user_key: str,
    auth_json_str: str,
    asin: str,
    guid: str,
    pos: int,
    content_type: str = "PDOC",
) -> None:
    auth = _authenticator_from_json(user_key, auth_json_str)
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
# Storyteller Direct DB Access (auto-linked via PocketID email)
# ---------------------------------------------------------------------------

def storyteller_get_user_id_by_email(email: str) -> Optional[str]:
    if not email or not os.path.exists(STORYTELLER_DB_PATH):
        return None
    conn = sqlite3.connect(STORYTELLER_DB_PATH, timeout=15.0)
    try:
        row = conn.execute(
            "SELECT id FROM user WHERE lower(email) = lower(?)", (email.strip(),)
        ).fetchone()
        return str(row[0]) if row else None
    finally:
        conn.close()


def storyteller_list_books_db() -> List[Dict[str, Any]]:
    if not os.path.exists(STORYTELLER_DB_PATH):
        return []
    conn = sqlite3.connect(STORYTELLER_DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT b.uuid, b.title, b.asset_dir,
                   COALESCE(GROUP_CONCAT(c.name, ', '), '') AS author
            FROM book b
            LEFT JOIN book_to_creator btc ON btc.book_uuid = b.uuid
            LEFT JOIN creator c ON c.uuid = btc.creator_uuid
            GROUP BY b.uuid
            ORDER BY b.title COLLATE NOCASE
            """
        ).fetchall()
        return [
            {
                "uuid": r["uuid"],
                "title": r["title"] or "Untitled",
                "author": r["author"] or "",
                "asset_dir": r["asset_dir"] or "",
            }
            for r in rows
        ]
    finally:
        conn.close()


def storyteller_get_position_db(user_id: str, book_uuid: str) -> Optional[Dict[str, Any]]:
    if not user_id or not os.path.exists(STORYTELLER_DB_PATH):
        return None
    conn = sqlite3.connect(STORYTELLER_DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT locator, timestamp FROM position WHERE user_id = ? AND book_uuid = ?",
            (user_id, book_uuid),
        ).fetchone()
        if not row or not row["locator"]:
            return None
        return {
            "locator": json.loads(row["locator"]),
            "timestamp": int(float(row["timestamp"] or 0)),
        }
    finally:
        conn.close()


def storyteller_update_position_db(
    user_id: str, book_uuid: str, locator: Dict[str, Any], timestamp_ms: int
) -> None:
    if not user_id or not os.path.exists(STORYTELLER_DB_PATH):
        return
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    loc_str = json.dumps(locator)
    conn = sqlite3.connect(STORYTELLER_DB_PATH, timeout=15.0)
    try:
        existing = conn.execute(
            "SELECT uuid, timestamp FROM position WHERE user_id = ? AND book_uuid = ?",
            (user_id, book_uuid),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE position SET locator = ?, timestamp = ?, updated_at = ? WHERE uuid = ?",
                (loc_str, float(timestamp_ms), now_iso, existing[0]),
            )
        else:
            conn.execute(
                """
                INSERT INTO position (uuid, user_id, book_uuid, locator, timestamp, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (str(uuid.uuid4()), user_id, book_uuid, loc_str, float(timestamp_ms), now_iso, now_iso),
            )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Storyteller v2 API
# ---------------------------------------------------------------------------

def storyteller_start_device_auth(base_url: str = STORYTELLER_INTERNAL_URL) -> Dict[str, Any]:
    resp = httpx.post(
        f"{base_url}/api/v2/device/start",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        content="{}",
        timeout=15.0,
    )
    resp.raise_for_status()
    return resp.json()


def storyteller_poll_device_token(
    device_code: str, base_url: str = STORYTELLER_INTERNAL_URL
) -> Tuple[int, Dict[str, Any]]:
    resp = httpx.post(
        f"{base_url}/api/v2/device/token",
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        json={"device_code": device_code},
        timeout=15.0,
    )
    try:
        body = resp.json()
    except Exception:
        body = {"raw": resp.text}
    return resp.status_code, body


def storyteller_list_books(token: str, base_url: str = STORYTELLER_INTERNAL_URL) -> List[Dict[str, Any]]:
    resp = httpx.get(
        f"{base_url}/api/v2/books",
        headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
        timeout=15.0,
    )
    resp.raise_for_status()
    data = resp.json()
    return data if isinstance(data, list) else data.get("books", [])


def storyteller_get_position(
    token: str, book_uuid: str, base_url: str = STORYTELLER_INTERNAL_URL
) -> Optional[Dict[str, Any]]:
    resp = httpx.get(
        f"{base_url}/api/v2/books/{book_uuid}/positions",
        headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
        timeout=15.0,
    )
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


def storyteller_update_position(
    token: str,
    book_uuid: str,
    locator: Dict[str, Any],
    timestamp_ms: int,
    base_url: str = STORYTELLER_INTERNAL_URL,
) -> int:
    resp = httpx.post(
        f"{base_url}/api/v2/books/{book_uuid}/positions",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        json={"locator": locator, "timestamp": timestamp_ms},
        timeout=15.0,
    )
    if resp.status_code not in (200, 204, 409):
        resp.raise_for_status()
    return resp.status_code


# ---------------------------------------------------------------------------
# KOSync (koreader-sync:7200) for Xteink / KOReader
# ---------------------------------------------------------------------------

def compute_koreader_md5(file_path: str) -> str:
    """KOReader's partial-MD5 document hash algorithm."""
    size = os.path.getsize(file_path)
    md5 = hashlib.md5()
    step = 1024
    with open(file_path, "rb") as f:
        for i in range(-1, 11):
            offset = 0 if i < 0 else (step << (2 * i))
            if offset >= size:
                break
            f.seek(offset)
            chunk = f.read(step)
            if not chunk:
                break
            md5.update(chunk)
    return md5.hexdigest()


def kosync_register_or_verify(username: str, pass_md5: str) -> Dict[str, Any]:
    """Create a new KOSync user on koreader-sync, or verify credentials if the user already exists."""
    headers = {
        "Accept": "application/vnd.koreader.v1+json",
        "Content-Type": "application/json",
    }
    try:
        resp = httpx.post(
            f"{KOSYNC_INTERNAL_URL}/users/create",
            headers=headers,
            json={"username": username, "password": pass_md5},
            timeout=10.0,
        )
        if resp.status_code in (200, 201):
            return {"ok": True, "created": True}
        if resp.status_code == 402:
            # User already exists — verify password via /users/auth
            auth = httpx.get(
                f"{KOSYNC_INTERNAL_URL}/users/auth",
                headers={
                    "x-auth-user": username,
                    "x-auth-key": pass_md5,
                    "Accept": "application/vnd.koreader.v1+json",
                },
                timeout=10.0,
            )
            if auth.status_code == 200:
                return {"ok": True, "created": False}
            return {"ok": False, "error": "Username is already taken or password is incorrect."}
        return {"ok": False, "error": f"Sync server returned HTTP {resp.status_code}"}
    except Exception as exc:
        logger.warning(f"KOSync register/verify failed: {exc}")
        return {"ok": False, "error": "Could not reach the KOReader sync server."}


def kosync_get_progress(username: str, pass_md5: str, doc_hash: str) -> Optional[Dict[str, Any]]:
    resp = httpx.get(
        f"{KOSYNC_INTERNAL_URL}/syncs/progress/{doc_hash}",
        headers={
            "x-auth-user": username,
            "x-auth-key": pass_md5,
            "Accept": "application/vnd.koreader.v1+json",
        },
        timeout=10.0,
    )
    if resp.status_code in (404, 502):
        return None
    if resp.status_code != 200:
        logger.warning(f"KOSync GET HTTP {resp.status_code}: {resp.text[:200]}")
        return None
    data = resp.json()
    if "percentage" not in data:
        return None
    return {
        "percentage": float(data["percentage"]),
        "progress": data.get("progress", ""),
        "timestamp_ms": int(float(data.get("timestamp", time.time())) * 1000),
    }


def kosync_put_progress(
    username: str, pass_md5: str, doc_hash: str, percentage: float, device_name: str = "StorytellerBridge"
) -> None:
    payload = {
        "document": doc_hash,
        "progress": f"{percentage:.4f}",
        "percentage": round(max(0.0, min(1.0, percentage)), 6),
        "device": device_name,
        "device_id": "storyteller-bridge",
    }
    resp = httpx.put(
        f"{KOSYNC_INTERNAL_URL}/syncs/progress",
        headers={
            "x-auth-user": username,
            "x-auth-key": pass_md5,
            "Accept": "application/vnd.koreader.v1+json",
            "Content-Type": "application/json",
        },
        json=payload,
        timeout=10.0,
    )
    if resp.status_code not in (200, 201):
        logger.warning(f"KOSync PUT HTTP {resp.status_code}: {resp.text[:200]}")


# ---------------------------------------------------------------------------
# EPUB Spine & Locator Helpers
# ---------------------------------------------------------------------------

def find_storyteller_epub(title: str) -> Optional[str]:
    if not os.path.exists(STORYTELLER_ASSETS_DIR):
        return None
    norm = _norm_title(title)
    for folder in os.listdir(STORYTELLER_ASSETS_DIR):
        fnorm = _norm_title(folder)
        if norm and (norm in fnorm or fnorm in norm):
            text_dir = os.path.join(STORYTELLER_ASSETS_DIR, folder, "text")
            if os.path.isdir(text_dir):
                for fname in os.listdir(text_dir):
                    if fname.endswith(".epub"):
                        return os.path.join(text_dir, fname)
    return None


def inspect_epub_spine(epub_path: str) -> Tuple[int, List[Tuple[str, int]]]:
    """Return (total_chars, [(href, char_len), ...]) for mapping progression <-> Readium locator."""
    if not epub_path or not os.path.exists(epub_path):
        return 350000, []
    try:
        with zipfile.ZipFile(epub_path, "r") as zf:
            container_xml = zf.read("META-INF/container.xml")
            c_root = ET.fromstring(container_xml)
            rf = c_root.find(".//{*}rootfile")
            if rf is None:
                return 350000, []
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
            total = 0
            for iref in opf_root.findall(".//{*}spine/{*}itemref"):
                idref = iref.attrib.get("idref")
                href = manifest.get(idref or "")
                if not href:
                    continue
                full_href = f"{opf_dir}/{href}".lstrip("/") if opf_dir else href
                try:
                    raw = zf.read(full_href).decode("utf-8", errors="ignore")
                    text_len = max(1, len(re.sub(r"<[^>]+>", "", raw)))
                except KeyError:
                    text_len = 1000
                spine_items.append((href, text_len))
                total += text_len
            return max(total, 10000), spine_items
    except Exception as exc:
        logger.warning(f"EPUB spine inspection failed for {epub_path}: {exc}")
        return 350000, []


def build_readium_locator(epub_path: str, total_progression: float) -> Dict[str, Any]:
    prog = max(0.0, min(1.0, float(total_progression)))
    total, spine = inspect_epub_spine(epub_path)
    if not spine:
        return {
            "href": "index.xhtml",
            "type": "application/xhtml+xml",
            "locations": {"progression": prog, "totalProgression": prog},
        }
    target = prog * total
    acc = 0
    chosen_href = spine[0][0]
    chapter_prog = 0.0
    for href, clen in spine:
        if acc + clen >= target or href == spine[-1][0]:
            chosen_href = href
            chapter_prog = max(0.0, min(1.0, (target - acc) / max(clen, 1)))
            break
        acc += clen
    return {
        "href": chosen_href,
        "type": "application/xhtml+xml",
        "locations": {
            "progression": round(chapter_prog, 6),
            "totalProgression": round(prog, 6),
        },
    }


def _norm_title(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


# ---------------------------------------------------------------------------
# Bidirectional Sync Loop (3-rule delta model + conflict hold)
# ---------------------------------------------------------------------------

def _candidate_kosync_hashes(link: Dict[str, Any], epub_path: str) -> List[str]:
    """Return deduplicated candidate KOSync hashes (filename MD5 for CrossInk/KOReader + partial file MD5)."""
    cands: List[str] = []
    if link.get("kosync_hash"):
        cands.append(link["kosync_hash"])
    if epub_path:
        fn_md5 = hashlib.md5(os.path.basename(epub_path).encode("utf-8")).hexdigest()
        if fn_md5 not in cands:
            cands.append(fn_md5)
    title = (link.get("title") or "").strip()
    if title:
        t_md5 = hashlib.md5(f"{title}.epub".encode("utf-8")).hexdigest()
        if t_md5 not in cands:
            cands.append(t_md5)
    if epub_path and os.path.exists(epub_path):
        try:
            p_md5 = compute_koreader_md5(epub_path)
            if p_md5 not in cands:
                cands.append(p_md5)
        except Exception:
            pass
    return cands


def sync_user_books(user_key: str) -> Dict[str, Any]:
    acct = sync_store.get_user_account(user_key)
    if not acct:
        return {"synced": 0, "conflicts": 0, "skipped": "No sync account configured"}

    st_user_id = storyteller_get_user_id_by_email(acct.get("email") or "")
    st_token = acct.get("storyteller_token")
    if not st_user_id and not st_token:
        return {"synced": 0, "conflicts": 0, "skipped": "No Storyteller account found"}

    st_url = acct.get("storyteller_url") or STORYTELLER_INTERNAL_URL
    k_auth = acct.get("kindle_auth_json")
    ko_user = acct.get("kosync_user")
    ko_pass = acct.get("kosync_pass_md5")
    policy = acct.get("conflict_policy") or "latest"

    # Auto-seed book_sync_links for all Storyteller books & auto-match Kindle ASINs
    if (ko_user and ko_pass) or k_auth:
        existing_by_uuid = {l["storyteller_uuid"]: l for l in sync_store.list_book_links(user_key)}
        k_pdocs: List[Dict[str, Any]] = []
        if k_auth:
            try:
                if acct.get("kindle_library_json"):
                    k_pdocs = json.loads(acct["kindle_library_json"])
                else:
                    k_pdocs = list_pdocs(user_key, k_auth)
            except Exception as ke:
                logger.warning(f"Kindle PDOC auto-match fetch skipped: {ke}")

        def _clean_match_key(t: str) -> str:
            t = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", t or "")
            return _norm_title(t)

        k_by_key: Dict[str, str] = {}
        for p in k_pdocs:
            pasin = p.get("asin") or ""
            pt = p.get("title") or ""
            if pasin and pt:
                k_by_key[_norm_title(pt)] = pasin
                ck = _clean_match_key(pt)
                if ck and ck not in k_by_key:
                    k_by_key[ck] = pasin

        try:
            st_books = storyteller_list_books_db() if st_user_id else storyteller_list_books(st_token, st_url)
            for b in st_books:
                buuid = b.get("uuid")
                if not buuid:
                    continue
                btitle = b.get("title") or ""
                matched_asin = ""
                if k_by_key and btitle:
                    nt = _norm_title(btitle)
                    ct = _clean_match_key(btitle)
                    matched_asin = k_by_key.get(nt) or k_by_key.get(ct) or ""
                    if not matched_asin and len(ct) >= 6:
                        for kk, ka in k_by_key.items():
                            if ct in kk or (len(kk) >= 6 and kk in ct):
                                matched_asin = ka
                                break
                ex = existing_by_uuid.get(buuid)
                if not ex:
                    ep = find_storyteller_epub(btitle) or ""
                    fn_hash = hashlib.md5(os.path.basename(ep).encode("utf-8")).hexdigest() if ep else (
                        hashlib.md5(f"{btitle}.epub".encode("utf-8")).hexdigest() if btitle else ""
                    )
                    sync_store.upsert_book_link(
                        user_key,
                        buuid,
                        title=btitle,
                        author=b.get("author") or "",
                        epub_path=ep,
                        kosync_hash=fn_hash,
                        kindle_asin=matched_asin,
                    )
                elif matched_asin and not ex.get("kindle_asin"):
                    sync_store.upsert_book_link(user_key, buuid, kindle_asin=matched_asin)
        except Exception as exc:
            logger.warning(f"Auto-seeding Storyteller book links failed: {exc}")

    links = [l for l in sync_store.list_book_links(user_key) if l.get("enabled", 1)]

    synced = 0
    conflicts = 0
    details: List[Dict[str, Any]] = []

    for link in links:
        if link.get("pending_conflict"):
            conflicts += 1
            continue

        total_chars = link.get("total_chars") or 0
        epub_path = link.get("epub_path") or find_storyteller_epub(link["title"]) or ""
        if total_chars <= 0 and epub_path:
            total_chars, _ = inspect_epub_spine(epub_path)
        if total_chars <= 0:
            total_chars = 350000

        cand_hashes = _candidate_kosync_hashes(link, epub_path)
        kosync_hash = cand_hashes[0] if cand_hashes else ""

        # 1. Read Storyteller position (direct DB via PocketID email, fallback to API token)
        st_pos = None
        st_prog = None
        st_ts = None
        try:
            if st_user_id:
                st_pos = storyteller_get_position_db(st_user_id, link["storyteller_uuid"])
            elif st_token:
                st_pos = storyteller_get_position(st_token, link["storyteller_uuid"], st_url)
            if st_pos and st_pos.get("locator"):
                locs = st_pos["locator"].get("locations") or {}
                if "totalProgression" in locs:
                    st_prog = float(locs["totalProgression"])
                elif "progression" in locs:
                    st_prog = float(locs["progression"])
                st_ts = int(st_pos.get("timestamp") or int(time.time() * 1000))
        except Exception as exc:
            logger.warning(f"Storyteller GET failed for {link['title']}: {exc}")

        # 2. Read Kindle sidecar
        k_sidecar = None
        k_prog = None
        if k_auth and link.get("kindle_asin"):
            try:
                k_sidecar = get_kindle_sidecar(user_key, k_auth, link["kindle_asin"])
                if k_sidecar:
                    k_prog = max(0.0, min(1.0, k_sidecar["location"] / float(total_chars)))
            except Exception as exc:
                logger.warning(f"Kindle GET failed for {link['title']}: {exc}")

        # 3. Read KOSync (check filename MD5 for CrossInk/CrossPoint + partial file MD5 for KOReader)
        ko_pos = None
        ko_prog = None
        if ko_user and ko_pass and cand_hashes:
            for chash in cand_hashes:
                try:
                    pos = kosync_get_progress(ko_user, ko_pass, chash)
                    if pos and (ko_pos is None or pos["timestamp_ms"] > ko_pos["timestamp_ms"]):
                        ko_pos = pos
                        ko_prog = float(pos["percentage"])
                        kosync_hash = chash
                except Exception as exc:
                    logger.warning(f"KOSync GET failed for {link['title']} ({chash}): {exc}")

        # Determine which sources changed since last sync
        changed: List[Dict[str, Any]] = []
        if st_prog is not None:
            last_st = link.get("last_storyteller_prog")
            if last_st is None or abs(st_prog - float(last_st)) > DEADBAND:
                changed.append({"source": "storyteller", "prog": st_prog, "ts": st_ts or 0})

        if k_sidecar is not None and k_prog is not None:
            last_loc = link.get("last_kindle_loc")
            last_tok = link.get("last_kindle_sync_token")
            token_changed = bool(last_tok and k_sidecar["sync_token"] != last_tok)
            loc_changed = last_loc is None or abs(k_prog - (float(last_loc) / total_chars)) > DEADBAND
            if token_changed or loc_changed:
                changed.append({
                    "source": "kindle",
                    "prog": k_prog,
                    "ts": k_sidecar["timestamp_ms"],
                    "loc": k_sidecar["location"],
                })

        if ko_pos is not None and ko_prog is not None:
            last_ko = link.get("last_kosync_prog")
            if last_ko is None or abs(ko_prog - float(last_ko)) > DEADBAND:
                changed.append({"source": "kosync", "prog": ko_prog, "ts": ko_pos["timestamp_ms"]})

        if not changed:
            sync_store.upsert_book_link(
                user_key,
                link["storyteller_uuid"],
                epub_path=epub_path,
                total_chars=total_chars,
                kosync_hash=kosync_hash,
                kindle_guid=(k_sidecar["guid"] if k_sidecar else link.get("kindle_guid", "")),
                last_synced_at=time.time(),
            )
            continue

        # Multiple sources changed simultaneously -> conflict!
        if len(changed) > 1 and max(c["prog"] for c in changed) - min(c["prog"] for c in changed) > DEADBAND:
            if policy == "prompt":
                conflict_obj = {
                    "detected_at": time.time(),
                    "title": link["title"],
                    "options": changed,
                }
                sync_store.upsert_book_link(
                    user_key,
                    link["storyteller_uuid"],
                    epub_path=epub_path,
                    total_chars=total_chars,
                    kosync_hash=kosync_hash,
                    kindle_guid=(k_sidecar["guid"] if k_sidecar else link.get("kindle_guid", "")),
                    pending_conflict_json=json.dumps(conflict_obj),
                )
                conflicts += 1
                details.append({"title": link["title"], "action": "conflict_held"})
                continue
            elif policy == "furthest":
                winner = max(changed, key=lambda c: c["prog"])
            else:
                winner = max(changed, key=lambda c: c["ts"])
        else:
            winner = changed[0]

        _push_winner(
            user_key=user_key,
            acct=acct,
            link=link,
            winner_source=winner["source"],
            target_prog=winner["prog"],
            epub_path=epub_path,
            total_chars=total_chars,
            kosync_hash=kosync_hash,
            kindle_guid=(k_sidecar["guid"] if k_sidecar else link.get("kindle_guid", "")),
        )
        synced += 1
        details.append({
            "title": link["title"],
            "action": f"pushed_from_{winner['source']}",
            "percent": round(winner["prog"] * 100, 1),
        })

    return {"synced": synced, "conflicts": conflicts, "details": details}


def resolve_conflict(user_key: str, link_id: int, winner_source: str) -> Dict[str, Any]:
    acct = sync_store.get_user_account(user_key)
    link = sync_store.get_book_link(user_key, link_id)
    if not acct or not link or not link.get("pending_conflict"):
        raise ValueError("Conflict not found")

    options = link["pending_conflict"].get("options", [])
    chosen = next((o for o in options if o["source"] == winner_source), None)
    if not chosen:
        raise ValueError(f"Invalid winner source: {winner_source}")

    total_chars = link.get("total_chars") or 350000
    epub_path = link.get("epub_path") or find_storyteller_epub(link["title"]) or ""
    kosync_hash = link.get("kosync_hash") or ""

    _push_winner(
        user_key=user_key,
        acct=acct,
        link=link,
        winner_source=chosen["source"],
        target_prog=float(chosen["prog"]),
        epub_path=epub_path,
        total_chars=total_chars,
        kosync_hash=kosync_hash,
        kindle_guid=link.get("kindle_guid", ""),
    )
    return {"resolved": True, "winner": winner_source, "percent": round(float(chosen["prog"]) * 100, 1)}


def _push_winner(
    *,
    user_key: str,
    acct: Dict[str, Any],
    link: Dict[str, Any],
    winner_source: str,
    target_prog: float,
    epub_path: str,
    total_chars: int,
    kosync_hash: str,
    kindle_guid: str,
) -> None:
    now_ms = int(time.time() * 1000)
    st_token = acct.get("storyteller_token")
    st_url = acct.get("storyteller_url") or STORYTELLER_INTERNAL_URL
    k_auth = acct.get("kindle_auth_json")
    ko_user = acct.get("kosync_user")
    ko_pass = acct.get("kosync_pass_md5")

    target_loc = max(1, int(round(target_prog * total_chars)))
    new_sync_token = link.get("last_kindle_sync_token")

    if winner_source != "storyteller":
        locator = build_readium_locator(epub_path, target_prog)
        st_user_id = storyteller_get_user_id_by_email(acct.get("email") or "")
        if st_user_id:
            storyteller_update_position_db(st_user_id, link["storyteller_uuid"], locator, now_ms)
        elif st_token:
            storyteller_update_position(st_token, link["storyteller_uuid"], locator, now_ms, st_url)

    if winner_source != "kindle" and k_auth and link.get("kindle_asin"):
        set_kindle_sidecar(user_key, k_auth, link["kindle_asin"], kindle_guid, target_loc)
        after = get_kindle_sidecar(user_key, k_auth, link["kindle_asin"])
        if after:
            new_sync_token = after.get("sync_token", new_sync_token)
            kindle_guid = after.get("guid", kindle_guid)

    if winner_source != "kosync" and ko_user and ko_pass and kosync_hash:
        kosync_put_progress(ko_user, ko_pass, kosync_hash, target_prog)

    sync_store.upsert_book_link(
        user_key,
        link["storyteller_uuid"],
        epub_path=epub_path,
        total_chars=total_chars,
        kosync_hash=kosync_hash,
        kindle_guid=kindle_guid,
        last_kindle_loc=target_loc,
        last_kindle_sync_token=new_sync_token,
        last_storyteller_prog=target_prog,
        last_storyteller_ts=now_ms,
        last_kosync_prog=target_prog,
        last_kosync_ts=now_ms,
        pending_conflict_json=None,
        last_synced_at=time.time(),
    )
