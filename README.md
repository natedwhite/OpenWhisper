# OpenWhisper

Minimal Python reference for **unjailbroken Kindle Whispersync progress sync** (`PDOC` / `EBOK`) and **Send-to-Kindle** from a single Amazon sign-in.

## How it works
1. **Single Amazon Sign-In (`oauth_example.py`)**: Launches an on-demand headless Playwright browser (shutting it down immediately after login) to stream Amazon's Kindle-for-iOS (`AGZZ1ST63LKBW`) PKCE OAuth page over WebSockets, capturing the `/ap/maplanding` authorization code and exchanging it for an `adp_token` + `device_private_key`.
2. **Whispersync Sidecar (`kindle_sync.py`)**: Uses `audible.Authenticator` for RSA-SHA256 ADP request signing to list Kindle documents (`FionaTodoListProxy/syncMetaData`) and `GET`/`POST` reading locations (`FionaCDEServiceEngine/sidecar` — `kindle.most_recent_read` / `kindle.lpr`).
3. **Send-to-Kindle Reuse (`stk_client_from_auth`)**: Passes the exact same `adp_token` + `device_private_key` into `stkclient.Client(DeviceInfo(...))` so users only sign in to Amazon once.

## Files
- `kindle_sync.py` — PKCE OAuth registration, ADP request signing, `list_pdocs`, `get_kindle_sidecar`, `set_kindle_sidecar`, `stk_client_from_auth`, and `inspect_epub_spine`.
- `oauth_example.py` — Minimal FastAPI WebSocket handler for the on-demand Playwright Amazon sign-in.
- `requirements.txt` — Python dependencies.
