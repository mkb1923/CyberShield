"""Optional browser smoke. Build frontend first. Run as a separate pytest process."""

import os
import threading
import time
from pathlib import Path
import uvicorn
from fastapi.staticfiles import StaticFiles
from tests.test_access import client, login, m, pw  # noqa: F401
from tests.test_v10_correlation import enable, fails
from tests.test_v9 import ingest


def test_ui(client):  # noqa: F811
    from playwright.sync_api import sync_playwright

    assert m.origin == "http://127.0.0.1:18086"
    login(client)
    enable(client)
    ingest(
        client,
        "linux",
        "\n".join(
            fails(12)
            + [
                "2026-12-17T07:05:00Z web01 sshd: Accepted password for mallory from 192.0.2.66 port 22"
            ]
        ),
    )
    static = StaticFiles(
        directory=Path(__file__).resolve().parents[2] / "frontend/dist", html=True
    )

    async def site(scope, receive, send):
        app = (
            m.app
            if scope["type"] != "http" or scope["path"].startswith("/api/")
            else static
        )
        await app(scope, receive, send)

    server = uvicorn.Server(
        uvicorn.Config(
            site, host="127.0.0.1", port=18086, log_level="error", lifespan="off"
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.03)
        assert server.started
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM"))
            page = browser.new_page(locale="tr-TR")
            page.set_default_timeout(6000)
            errors = []
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.goto(m.origin + "/#rules")
            page.fill("[name=name]", "root")
            page.fill("[type=password]", pw)
            page.locator("form button").first.click()
            page.locator("[name=name]").first.wait_for(state="hidden")
            page.goto(m.origin + "/#rules")
            assert page.locator("[name=behavior_weight]").input_value() == "5"
            assert page.locator("[name=pressure_minutes]").input_value() == "60"
            page.locator(".pagehead .tools button").first.click()
            page.locator("summary", has_text="Sigma").click()
            page.fill(
                "[name=sigma]",
                "title: Example\nname: demo_rule\nlogsource: {category: normalized}\ndetection:\n  selection: {User: user1}\n  condition: selection",
            )
            page.locator("details button", has_text="JSON").click()
            page.wait_for_function(
                """() => document.querySelector('textarea[rows="18"]').value.includes('demo_rule')"""
            )
            page.goto(m.origin + "/#response")
            page.fill("[name=stop_reason]", "Offline drill")
            page.locator("form:has([name=stop_reason]) button").click()
            page.locator("dialog[open] button").last.click()
            page.locator("strong[role=alert]", has_text="Offline drill").wait_for()
            page.goto(m.origin + "/#threats")
            page.locator("tr.clickable").first.wait_for()
            for btn in page.locator("button.detail-toggle").all():
                btn.click()
                if page.locator("tr.expanded details").count():
                    break
            page.locator("tr.expanded details summary").first.click()
            assert "brute_force" in page.locator("ol.observations").first.inner_text()
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            assert not errors
            browser.close()
    finally:
        server.should_exit = True
        thread.join(5)
