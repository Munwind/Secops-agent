import pathlib, sys
from playwright.sync_api import sync_playwright
src = pathlib.Path(sys.argv[1]).resolve(); out = sys.argv[2]
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1640, "height": 1200}, device_scale_factor=2)
    pg.goto(src.as_uri()); pg.wait_for_timeout(1500)
    pg.locator("#c").screenshot(path=out); b.close()
print("ok")
