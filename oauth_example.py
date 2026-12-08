"""
Minimal FastAPI example for:
1. On-demand headless Playwright Amazon PKCE OAuth login (Kindle for iOS AGZZ1ST63LKBW)
2. Reusing the single ADP credential (adp_token + device_private_key) with stkclient
"""
import asyncio
import json
import logging
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

import kindle_sync
import sync_store

logger = logging.getLogger(__name__)
app = FastAPI()


def stk_client_from_kindle_auth(kindle_auth_json: str):
    """Build an stkclient.Client directly from the single Kindle-for-iOS ADP credential."""
    import stkclient
    from stkclient.model import DeviceInfo

    kd = json.loads(kindle_auth_json)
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


@app.websocket("/ws/kindle-login")
async def ws_kindle_login(ws: WebSocket, user_key: str = "default"):
    """Stream Amazon's Kindle OAuth sign-in page over WebSockets and capture the PKCE code."""
    await ws.accept()
    oauth_ctx = kindle_sync.build_kindle_oauth("us")
    captured_code: asyncio.Future[str] = asyncio.get_running_loop().create_future()

    def check_url(url: str) -> None:
        if captured_code.done():
            return
        if "/ap/maplanding" in url:
            try:
                captured_code.set_result(kindle_sync.extract_auth_code(url))
            except Exception:
                pass

    browser = None
    input_task = None
    try:
        from playwright.async_api import async_playwright

        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=["--disable-blink-features=AutomationControlled", "--no-sandbox"],
            )
            context = await browser.new_context(
                viewport={"width": 430, "height": 720},
                user_agent=(
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
                    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
                ),
                locale="en-US",
                is_mobile=True,
                has_touch=False,
            )
            page = await context.new_page()
            page.on("framenavigated", lambda frame: check_url(frame.url))
            page.on("request", lambda req: check_url(req.url))

            cdp = await context.new_cdp_session(page)

            async def on_frame(params: dict) -> None:
                try:
                    await cdp.send("Page.screencastFrameAck", {"sessionId": params["sessionId"]})
                    await ws.send_json({"type": "frame", "data": params["data"]})
                except Exception:
                    pass

            cdp.on("Page.screencastFrame", lambda params: asyncio.create_task(on_frame(params)))
            await cdp.send(
                "Page.startScreencast",
                {"format": "jpeg", "quality": 80, "maxWidth": 430, "maxHeight": 720, "everyNthFrame": 1},
            )

            await page.goto(oauth_ctx["signin_url"], wait_until="domcontentloaded")
            await ws.send_json({"type": "status", "text": "Sign in to Amazon"})

            async def pump_input() -> None:
                try:
                    while True:
                        msg = await ws.receive_json()
                        mtype = msg.get("type")
                        if mtype == "click":
                            await page.mouse.click(msg["x"], msg["y"])
                        elif mtype == "wheel":
                            await page.mouse.wheel(msg.get("dx", 0), msg.get("dy", 0))
                        elif mtype == "text":
                            await page.keyboard.insert_text(msg["text"])
                        elif mtype == "key":
                            key_map = {
                                "Enter": "Enter", "Backspace": "Backspace", "Tab": "Tab",
                                "Escape": "Escape", "ArrowLeft": "ArrowLeft", "ArrowRight": "ArrowRight",
                                "ArrowUp": "ArrowUp", "ArrowDown": "ArrowDown", "Delete": "Delete",
                            }
                            mapped = key_map.get(msg.get("key", ""))
                            if mapped:
                                await page.keyboard.press(mapped)
                except WebSocketDisconnect:
                    if not captured_code.done():
                        captured_code.cancel()

            input_task = asyncio.create_task(pump_input())
            auth_code = await asyncio.wait_for(captured_code, timeout=300)
            kdata = await asyncio.to_thread(kindle_sync.register_kindle_device, oauth_ctx, auth_code)
            device_name = kdata.get("device_info", {}).get("device_name", "Kindle")

            sync_store.upsert_user_account(
                user_key,
                kindle_auth_json=json.dumps(kdata),
                kindle_device_name=device_name,
            )
            await ws.send_json({"type": "complete", "device_name": device_name})
    except asyncio.CancelledError:
        pass
    except asyncio.TimeoutError:
        await ws.send_json({"type": "error", "text": "Timed out waiting for Amazon sign-in."})
    finally:
        if input_task:
            input_task.cancel()
        if browser:
            await browser.close()
