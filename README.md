# Kindle + Storyteller + KOSync Progress Sync

Lightweight Python module for bidirectional reading-progress sync between an **unjailbroken Kindle** (Send-to-Kindle `PDOC`s), **Storyteller**, and **KOReader / CrossPoint (`kosync`)**, plus **Send to Kindle** delivery from a single Amazon sign-in.

## How it works
1. **Single Amazon Sign-In (`oauth_example.py`)**: Streams Amazon's Kindle-for-iOS (`AGZZ1ST63LKBW`) PKCE OAuth login through an on-demand headless Playwright browser over WebSockets (so 2FA/CAPTCHAs work natively, and Chromium shuts down immediately after). Exchanges the redirect code via `audible` for an `adp_token` + `device_private_key`.
2. **Kindle Whispersync / Sidecar (`kindle_sync.py`)**: Uses those RSA-SHA256-signed ADP credentials to list `PDOC` documents (`FionaTodoListProxy/syncMetaData`) and `GET`/`POST` reading locations (`FionaCDEServiceEngine/sidecar` — `kindle.most_recent_read` / `kindle.lpr`).
3. **Send to Kindle reuse (`stkclient`)**: Reuses the same `adp_token` + `device_private_key` via `stkclient.Client(DeviceInfo(...))` so users only sign in to Amazon once.
4. **Storyteller & KOSync (`kindle_sync.py`, `sync_store.py`)**: Reads/writes Storyteller Readium locators (via `storyteller.db` or API) and syncs with `koreader/kosync` (matching both filename MD5 for CrossPoint/CrossInk and partial file MD5 for KOReader), storing per-user tokens and book links in SQLite.

## Files
- `kindle_sync.py` — Kindle PKCE OAuth registration, `syncMetaData` PDOC listing, `sidecar` GET/POST, EPUB spine character-offset conversion, Storyteller DB/API helpers, KOSync client, and the bidirectional `sync_user_books()` loop.
- `sync_store.py` — SQLite persistence for user accounts and book sync links.
- `oauth_example.py` — Minimal FastAPI WebSocket handler for the on-demand Playwright Amazon login + `stkclient` helper.
- `requirements.txt` — Python dependencies.

## Environment variables
- `SYNC_DB_PATH` (default: `./data/bridge.db`)
- `STORYTELLER_DB_PATH` (default: `/data/storyteller.db`)
- `STORYTELLER_ASSETS_DIR` (default: `/data/assets`)
- `STORYTELLER_INTERNAL_URL` (default: `http://storyteller:8001`)
- `KOSYNC_INTERNAL_URL` (default: `http://koreader-sync:17200`)
