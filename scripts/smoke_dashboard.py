"""Exercise the built dashboard against a disposable local backend."""

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import httpx
from playwright.sync_api import expect, sync_playwright

from smoke_e2e import BASE, PASSWORD, ROOT, start_backend

UI = "http://127.0.0.1:5173"
ROUTES = {
    "/": "Security overview",
    "/devices": "Device inventory",
    "/monitoring": "Endpoint monitoring",
    "/processes": "Process monitor",
    "/network": "Network telemetry",
    "/remote": "Remote support sessions",
    "/scans": "Scans & assessments",
    "/threats": "Threat detection & defense center",
    "/events": "Security events",
    "/inventory": "Network inventory",
    "/wireless": "Wi-Fi & BLE observations",
    "/audit": "Audit log",
    "/settings": "Settings & user management",
}


def wait_ready(process, url):
    with httpx.Client(timeout=2, trust_env=False) as client:
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError(f"Server exited during startup at {url}")
            try:
                if client.get(url).is_success:
                    return
            except httpx.TransportError:
                pass
            time.sleep(0.2)
    raise RuntimeError(f"Server did not start at {url}")


def check_dashboard():
    with sync_playwright() as playwright:
        executable = os.environ.get("SENTINEL_BROWSER") or shutil.which("chromium")
        browser = playwright.chromium.launch(executable_path=executable)
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))

        def check_response(response):
            if response.status >= 400:
                errors.append(f"{response.status} {response.url}")

        page.on("response", check_response)
        page.goto(UI)
        expect(page).to_have_url(UI + "/login")
        page.locator("#username").fill("admin")
        page.locator("#password").fill(PASSWORD)
        page.locator('button[type="submit"]').click()
        expect(page.get_by_text("Live channel", exact=True)).to_be_visible(timeout=15000)
        for path, title in ROUTES.items():
            page.locator(f'nav a[href="{path}"]').click()
            expect(page).to_have_url(UI + path)
            expect(page.locator("main h2").first).to_have_text(title)
            print(f"OK {path}")
        page.get_by_role("button", name="Sign out").click()
        expect(page).to_have_url(UI + "/login")
        page.goto(UI + "/audit")
        expect(page).to_have_url(UI + "/login")
        browser.close()
        if errors:
            raise AssertionError(errors)


def main():
    dashboard = ROOT / "dashboard"
    with tempfile.TemporaryDirectory(prefix="sentinel-ui-") as directory:
        backend = start_backend(Path(directory))
        try:
            wait_ready(backend, BASE + "/api/health")
            with subprocess.Popen(
                ["node_modules/.bin/vite", "preview", "--host", "127.0.0.1",
                 "--port", "5173", "--strictPort"],
                env={**os.environ, "SENTINEL_DEV_BACKEND": BASE},
                cwd=dashboard,
            ) as preview:
                try:
                    wait_ready(preview, UI)
                    check_dashboard()
                finally:
                    preview.terminate()
        finally:
            backend.terminate()
            backend.wait(timeout=10)
            backend._log.close()
    print("Dashboard smoke test passed")


if __name__ == "__main__":
    main()
