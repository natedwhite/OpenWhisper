# OpenWhisper

Minimal Python reference for **unjailbroken Kindle Whispersync progress sync** (`PDOC` / `EBOK`) and **Send-to-Kindle** from a single Amazon sign-in.

## How it works
1. **Amazon PKCE OAuth (`kindle_sync.py`)**: Generates a Kindle-for-iOS (`AGZZ1ST63LKBW`) PKCE sign-in URL (`build_kindle_oauth`), extracts the authorization code from the `/ap/maplanding` redirect (`extract_auth_code`), and exchanges it for an `adp_token` + `device_private_key` (`register_kindle_device`).
2. **Whispersync Sidecar (`kindle_sync.py`)**: Uses `audible.Authenticator` for RSA-SHA256 ADP request signing to list Kindle documents (`FionaTodoListProxy/syncMetaData`) and `GET`/`POST` reading locations (`FionaCDEServiceEngine/sidecar` — `kindle.most_recent_read` / `kindle.lpr`).
3. **Exact Position Scaling (`get_pdoc_exact_length`)**: Amazon's Sidecar `pos` counts against the converted KF8/MOBI byte length, not raw EPUB character count. `get_pdoc_exact_length()` sends a lightweight 64 KB `Range: bytes=0-65535` request to `FionaCDEServiceEngine/FSDownloadContent`, parses the PalmDB/MOBI header (following EXTH `121` to the KF8 boundary for joint MOBI6+KF8 Send-to-Kindle files), and reads Amazon's exact `text_length` so `pos / text_length` maps to accurate reading percentages (~0.1% precision). `inspect_epub_spine()` (`visible_text + 45 × block_elements`) is included as an offline fallback.
4. **Send-to-Kindle Reuse (`stk_client_from_auth`)**: Passes the exact same `adp_token` + `device_private_key` into `stkclient.Client(DeviceInfo(...))` so users only sign in to Amazon once.

## Optional sign-in UI (`oauth_example.py`)
`oauth_example.py` (and Playwright/FastAPI) is **completely optional**. `kindle_sync.py` works standalone with any login flow—you can simply open `build_kindle_oauth()["signin_url"]` in a normal browser or webview and pass the `/ap/maplanding` redirect URL to `extract_auth_code()`. `oauth_example.py` is only included as a reference if you want an embedded, on-demand headless browser modal for handling Amazon 2FA/CAPTCHAs.

## Files
- `kindle_sync.py` — Core standalone module (PKCE OAuth, ADP signing, `list_pdocs`, `get_kindle_sidecar`, `set_kindle_sidecar`, `get_pdoc_exact_length`, `stk_client_from_auth`, `inspect_epub_spine`).
- `oauth_example.py` — Optional FastAPI + Playwright WebSocket sign-in reference.
- `requirements.txt` — Python dependencies.
