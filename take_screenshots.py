"""Take clean screenshots using Playwright headless Chromium."""

import time
from pathlib import Path
from playwright.sync_api import sync_playwright

OUT = Path("docs/screenshots")
OUT.mkdir(parents=True, exist_ok=True)
BASE = "http://127.0.0.1:7474"
W, H = 1400, 820


def capture(page, filename: str):
    page.wait_for_timeout(600)
    page.screenshot(path=str(OUT / filename), full_page=False)
    print(f"  saved {filename}")


with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": W, "height": H})

    # ── 1: Dashboard (initial state) ─────────────────────────────────────────
    page.goto(f"{BASE}/", wait_until="networkidle")
    page.wait_for_timeout(800)
    capture(page, "01_dashboard.png")

    # ── 2: Scan results ───────────────────────────────────────────────────────
    page.evaluate("""() => {
        document.getElementById('code-path').value = 'examples';
        startCodeScan();
    }""")
    # Wait until at least 10 finding cards appear in the DOM
    page.wait_for_selector(".finding-card:nth-child(10)", timeout=25000)
    page.wait_for_timeout(1500)  # let all animations settle
    capture(page, "02_scan_results.png")

    # ── 3: Finding card expanded ──────────────────────────────────────────────
    page.evaluate("""() => {
        const firstHeader = document.querySelector('.card-header');
        if (firstHeader) firstHeader.click();
    }""")
    page.wait_for_timeout(400)
    capture(page, "03_finding_expanded.png")

    # ── 4: Network tab ────────────────────────────────────────────────────────
    page.evaluate("() => switchTab('net')")
    page.wait_for_timeout(400)
    capture(page, "04_network_tab.png")

    browser.close()

print("\nAll screenshots saved.")
