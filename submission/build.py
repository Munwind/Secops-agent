"""Dựng hồ sơ nộp bài vào submission/dist/: PDF hướng dẫn 1 trang, slide PDF 10 trang, mã nguồn .zip (không có .env).

Chạy: python submission/build.py [--web https://link-online] [--api https://link-api]
"""
from __future__ import annotations

import argparse
import re
import shutil
import zipfile
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DIST = HERE / "dist"
EXCLUDE_DIRS = {".git", "node_modules", ".venv", ".next", "out", "__pycache__", ".pytest_cache", ".ruff_cache", "dist", "output",
                "raw", "video", ".claude-cache"}
KEY_RE = re.compile(rb"nvapi-[A-Za-z0-9_-]{30,}")
EXCLUDE_FILES = {".env", "secops.db", "secops.db-wal", "secops.db-shm", "dataset.jsonl", "holdout.jsonl"}


def env_value(key: str) -> str:
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    return ""


def render(web: str, api: str) -> None:
    pw_text = env_value("DEMO_PASSWORD") or "(xem DEMO_PASSWORD)"
    guide = (HERE / "huong-dan.html").read_text(encoding="utf-8")
    guide = guide.replace("{{WEB_URL}}", web).replace("{{API_URL}}", api).replace("{{PASSWORD}}", pw_text)
    tmp = HERE / "_guide.html"
    tmp.write_text(guide, encoding="utf-8")
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page()
        pg.goto(tmp.as_uri())
        pg.wait_for_timeout(1500)
        pg.pdf(path=str(DIST / "huong-dan-1-trang.pdf"), format="A4", print_background=True, margin={"top": "0", "bottom": "0", "left": "0", "right": "0"})
        pg = b.new_page(viewport={"width": 1600, "height": 900})
        pg.goto((HERE / "slides.html").as_uri())
        pg.wait_for_timeout(2000)
        pg.pdf(path=str(DIST / "slide-10-trang.pdf"), width="1600px", height="900px", print_background=True)
        b.close()
    tmp.unlink()


def make_zip() -> Path:
    out = DIST / "ma-nguon.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(ROOT.rglob("*")):
            rel = f.relative_to(ROOT)
            if f.is_dir() or any(part in EXCLUDE_DIRS for part in rel.parts) or f.name in EXCLUDE_FILES or f.suffix == ".pyc" or (f.suffix == ".log" and rel.parts[0] != "samples"):
                continue
            if rel.parts[:2] == ("tests", "reports") and f.suffix in (".webm", ".xml"):
                continue
            z.write(f, Path("he-thong-da-tac-tu-secops") / rel)
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
        assert not any(n.endswith("/.env") for n in names), "Không được đưa .env vào zip"
        for n in names:
            if n.endswith((".py", ".ts", ".tsx", ".md", ".json", ".yml", ".yaml", ".example", ".bat", ".txt")):
                assert not KEY_RE.search(z.read(n)), f"Lộ API key trong {n}"
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://127.0.0.1:8000")
    ap.add_argument("--api", default="")
    a = ap.parse_args()
    shutil.rmtree(DIST, ignore_errors=True)
    DIST.mkdir()
    render(a.web, a.api or a.web)
    z = make_zip()
    vids = sorted((ROOT / "demo" / "output").glob("*.mp4"))
    if vids:
        shutil.copy(vids[-1], DIST / "video-demo.mp4")
    for f in sorted(DIST.iterdir()):
        print(f"{f.name}: {f.stat().st_size / 1e6:.1f} MB")
