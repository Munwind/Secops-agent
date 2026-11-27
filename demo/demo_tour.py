"""Demo tự động theo ba/kich-ban-demo.md: quay video có giọng đọc và nhạc nền, xuất MP4 vào demo/output/.

Mạch: một chiến dịch tấn công đi từ API ví sang AD rồi mã hóa máy chủ; hệ thống gom thành một sự cố; Đội giám sát phân loại,
Đội điều tra, Quản lý ATTT duyệt rồi hệ thống mới thực thi; cuối cùng là phần phòng thủ lỗ hổng và IOC.

- Giọng đọc: Edge TTS (giọng neural tiếng Việt của Microsoft, cần mạng). Chỉ lời thoại trong LINES được gửi đi để đọc.
  Lời thoại được tạo trước khi quay và lưu đệm; mỗi câu hiện phụ đề đúng lúc phát, video chờ đủ độ dài câu.
- Nhạc nền: tổng hợp bằng bộ tạo âm của ffmpeg (vòng hợp âm Am–F–C–G có vang), không dùng nhạc có bản quyền;
  tự nhỏ đi khi có giọng đọc (sidechain).
- Đổi vai Đội giám sát / Đội điều tra / Quản lý ATTT bằng token đăng nhập qua API, không gõ lại form.

Chạy: QUAY-DEMO.bat  (hoặc: python demo/demo_tour.py). Cần CHAY-DEMO.bat và TAN-CONG-DEMO.bat đang chạy.
Không có mạng hoặc thiếu edge-tts: thêm --no-voice để quay chỉ có phụ đề và nhạc.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from datetime import datetime
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "demo" / "output"
CACHE = OUT / "voice-cache"
W, H = 1600, 900
ATTACK = os.getenv("ATTACK_CONSOLE", "http://127.0.0.1:8800")
VOICE = os.getenv("DEMO_VOICE", "vi-VN-HoaiMyNeural")   # hoặc vi-VN-NamMinhNeural (giọng nam)
RATE = os.getenv("DEMO_VOICE_RATE", "+10%")
TARGET_S = 180   # độ dài video mục tiêu (giây)

# ------------------------------------------------------------------ lời thoại (khóa → câu đọc, cũng là phụ đề)
LINES = {
    "intro": "Hệ thống đa tác tử hỗ trợ đội An ninh thông tin của ví điện tử. Tác tử phân tích và đề xuất, con người duyệt mọi hành động.",
    "tier1": "Vai Đội giám sát. Chưa có sự cố mới.",
    "attack1": "Công cụ tấn công chạy độc lập, gửi request thật từ bên ngoài.",
    "attack2": "Kịch bản: dò khai thác API ví, Kerberoasting, DCSync, vé Kerberos tự tạo, rồi mã hóa máy chủ tệp.",
    "alert": "Vài giây sau, sự cố đã có trên dashboard.",
    "inc1": "Tác tử điều phối gom các bước thành một chuỗi: ví, AD, máy chủ.",
    "inc2": "Điểm rủi ro có bảng cách tính, cộng điểm vì đánh vào AD và đi qua nhiều lớp.",
    "inc3": "Mỗi kết luận dẫn về đúng dòng log làm bằng chứng.",
    "t1a": "Đội giám sát tự xử lý việc nhẹ ở sự cố rủi ro thấp. Sự cố này rủi ro cao, nên chuyển Đội điều tra.",
    "t1b": "Nếu là báo nhầm, Đội giám sát đóng và ghi lý do.",
    "t2b": "Đội điều tra dùng Supervisor, chỉ với công cụ chỉ đọc.",
    "t2c": "Chặn IP trong thẩm quyền Đội điều tra nên tự duyệt. Việc hạ tầng thì chuyển Quản lý ATTT.",
    "t3a": "Quản lý ATTT chỉ nhận việc tác động hạ tầng.",
    "t3b": "Duyệt thì hệ thống mới vô hiệu tài khoản AD và cô lập máy.",
    "retry": "Tấn công lại thì bị chặn, mã 403.",
    "audit": "Mọi bước đều vào nhật ký kiểm toán, chỉ ghi thêm.",
    "vuln": "Phần phòng thủ: điểm ưu tiên lỗ hổng có bảng cách tính, gồm CVSS, KEV, mức phơi nhiễm và EPSS.",
    "vuln3": "Lỗ hổng chỉ được đóng khi quét lại không còn bản lỗi.",
    "ioc": "IOC từ abuse.ch được khớp thẳng với log.",
    "end1": "Trên bốn bộ dữ liệu: bắt đủ 310 trên 310 vụ tấn công, precision 0,63 đến 0,73.",
    "end2": "Báo thừa hơn bỏ sót, và mọi hành động đều qua người duyệt.",
}

OVERLAY_JS = """
(() => {
  const css = `
  #__sub { position: fixed; left: 250px; right: 250px; bottom: 26px; z-index: 99999; pointer-events: none; text-align: center; transition: opacity .25s; }
  #__sub span { display: inline; background: rgba(0,0,0,.86); color: #fff; font: 500 21px/1.55 "Be Vietnam Pro", "Segoe UI", sans-serif;
    padding: 4px 12px; -webkit-box-decoration-break: clone; box-decoration-break: clone; border-radius: 4px; }
  #__card { position: fixed; inset: 0; z-index: 100000; display: flex; align-items: center; justify-content: center; pointer-events: none;
    background: rgba(18, 6, 14, .55); opacity: 0; transition: opacity .35s; }
  #__card.on { opacity: 1; }
  #__card .b { background: #120610; color: #fff; border-radius: 22px; padding: 38px 56px 40px; min-width: 760px; max-width: 1100px; text-align: center;
    box-shadow: 0 30px 80px rgba(0,0,0,.45); border-top: 6px solid #e5489d; transform: scale(.96); transition: transform .35s;
    font-family: "Be Vietnam Pro", "Segoe UI", sans-serif; }
  #__card.on .b { transform: scale(1); }
  #__card .s { font-size: 20px; letter-spacing: .14em; text-transform: uppercase; color: #ff8fcb; font-weight: 700; }
  #__card .t { font-size: 46px; font-weight: 700; margin-top: 8px; line-height: 1.2; }
  #__card .d { font-size: 22px; color: #e9dbe4; margin-top: 14px; line-height: 1.5; }`;
  const st = document.createElement('style'); st.textContent = css;
  const add = () => {
    document.head.appendChild(st);
    const s = document.createElement('div'); s.id = '__sub'; s.style.opacity = '0'; s.innerHTML = '<span></span>'; document.body.appendChild(s);
    const c = document.createElement('div'); c.id = '__card'; c.innerHTML = '<div class="b"><div class="s"></div><div class="t"></div><div class="d"></div></div>';
    document.body.appendChild(c);
  };
  if (document.body) add(); else document.addEventListener('DOMContentLoaded', add);
  window.__sub = (t) => { const s = document.getElementById('__sub'); if (!s) return; s.firstChild.textContent = t; s.style.opacity = t ? '1' : '0'; };
  window.__card = (step, title, desc) => {
    const c = document.getElementById('__card'); if (!c) return;
    c.querySelector('.s').textContent = step; c.querySelector('.t').textContent = title; c.querySelector('.d').textContent = desc || '';
    c.classList.add('on');
  };
  window.__cardOff = () => { const c = document.getElementById('__card'); if (c) c.classList.remove('on'); };
})();
"""


# ------------------------------------------------------------------ âm thanh
def ffmpeg() -> str:
    import imageio_ffmpeg

    return imageio_ffmpeg.get_ffmpeg_exe()


def duration(path: Path) -> float:
    err = subprocess.run([ffmpeg(), "-i", str(path)], capture_output=True, text=True).stderr
    m = re.search(r"Duration: (\d+):(\d+):([\d.]+)", err)
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3)) if m else 0.0


def make_voice() -> dict[str, tuple[Path, float]]:
    """Đọc trước mọi câu trong LINES (lưu đệm theo nội dung, chạy lại không gọi mạng lần nữa)."""
    import edge_tts

    CACHE.mkdir(parents=True, exist_ok=True)
    out: dict[str, tuple[Path, float]] = {}

    async def speak(text: str, p: Path, tries: int) -> bool:
        for attempt in range(tries):   # dịch vụ thỉnh thoảng không trả âm thanh: thử lại có giãn cách
            try:
                await asyncio.wait_for(edge_tts.Communicate(text, VOICE, rate=RATE).save(str(p)), 40)   # dịch vụ đôi khi treo: giới hạn 40 giây
                if p.exists() and p.stat().st_size > 0:
                    return True
            except Exception:
                p.unlink(missing_ok=True)
            await asyncio.sleep(1.5 + 1.5 * attempt)
        return False

    async def one(key: str, text: str):
        h = hashlib.sha1(f"{VOICE}|{RATE}|{text}".encode()).hexdigest()[:16]
        p = CACHE / f"{key}-{h}.mp3"
        if not (p.exists() and p.stat().st_size > 0) and not await speak(text, p, tries=3):
            # dịch vụ đôi khi từ chối cả câu: đọc từng vế rồi nối lại
            parts = [x.strip() for x in re.split(r"(?<=[.,:;])\s+", text) if x.strip()]
            clips = []
            for i, part in enumerate(parts):
                q = CACHE / f"{key}-{h}-{i}.mp3"
                if not (q.exists() and q.stat().st_size > 0) and not await speak(part, q, tries=4):
                    raise RuntimeError(f"Không đọc được câu '{key}', vế: {part}")
                clips.append(q)
            lst = CACHE / f"{key}-{h}.txt"
            lst.write_text("".join(f"file '{c.as_posix()}'\n" for c in clips), encoding="utf-8")
            subprocess.run([ffmpeg(), "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-c", "copy", str(p)], check=True)
        out[key] = (p, duration(p))

    async def all_():
        for k, t in LINES.items():   # tuần tự cho nhẹ nhàng với dịch vụ
            await one(k, t)

    asyncio.run(all_())
    return out


def make_music(seconds: float, path: Path) -> None:
    """Nhạc nền tổng hợp: vòng Am–F–C–G mỗi hợp âm 4 giây, đường bao mềm để không lách cách khi đổi hợp âm, thêm vang."""
    c = "floor(mod(t,16)/4)"
    f1 = f"if(eq({c},0),220,if(eq({c},1),174.61,if(eq({c},2),261.63,196)))"
    f2 = f"if(eq({c},0),261.63,if(eq({c},1),220,if(eq({c},2),329.63,246.94)))"
    f3 = f"if(eq({c},0),329.63,if(eq({c},1),261.63,if(eq({c},2),392,293.66)))"
    env = "pow(sin(PI*mod(t,4)/4),0.7)"
    tone = (f"{env}*(0.24*sin(2*PI*{f1}*t)+0.18*sin(2*PI*{f2}*t)+0.16*sin(2*PI*{f3}*t)"
            f"+0.22*sin(PI*{f1}*t)+0.05*sin(4*PI*{f3}*t)*(0.5+0.5*sin(2*PI*2*t)))")
    expr = tone.replace(",", "\\,")
    flt = (f"aevalsrc=exprs={expr}|{expr}:s=44100:d={seconds:.2f},"
           "lowpass=f=2400,aecho=0.8:0.6:90|180:0.25|0.15,"
           f"afade=t=in:d=2,afade=t=out:st={max(seconds - 3, 0):.2f}:d=3,volume=0.9")
    subprocess.run([ffmpeg(), "-y", "-loglevel", "error", "-f", "lavfi", "-i", flt, "-ac", "2", str(path)], check=True)


def mux(webm: Path, voice: list[tuple[float, Path]], out: Path) -> None:
    """Ghép video + giọng đọc (đặt đúng mốc) + nhạc nền (nhỏ đi khi có giọng)."""
    dur = duration(webm)
    music = OUT / "music.wav"
    make_music(max(dur, TARGET_S) + 1, music)
    args = [ffmpeg(), "-y", "-loglevel", "error", "-i", str(webm), "-i", str(music)]
    for _, p in voice:
        args += ["-i", str(p)]
    parts, labels = [], []
    for i, (t, _) in enumerate(voice):
        ms = max(int(t * 1000), 0)
        parts.append(f"[{i + 2}:a]adelay={ms}|{ms},aformat=channel_layouts=stereo[v{i}]")
        labels.append(f"[v{i}]")
    if voice:
        parts.append(f"{''.join(labels)}amix=inputs={len(voice)}:normalize=0:dropout_transition=0,volume=1.6,asplit=2[vo][sc]")
        parts.append("[1:a]volume=0.22[mu]")
        parts.append("[mu][sc]sidechaincompress=threshold=0.03:ratio=6:attack=20:release=400[duck]")
        parts.append("[vo][duck]amix=inputs=2:normalize=0,alimiter=limit=0.95[aout]")
    else:
        parts.append("[1:a]volume=0.35[aout]")
    pad = max(TARGET_S - dur, 0)
    k = max(dur / (TARGET_S - 0.2), 1.0)   # quay dài hơn mục tiêu (máy chậm): tua nhanh đều cả hình lẫn tiếng cho vừa, không cắt đuôi
    parts.append(f"[0:v]setpts=PTS/{k:.5f},tpad=stop_mode=clone:stop_duration={pad:.2f}[vout]")
    if k > 1.0:
        parts[-2] = parts[-2].replace("[aout]", "[apre]")
        parts.append(f"[apre]atempo={k:.5f}[aout]")
    args += ["-filter_complex", ";".join(parts), "-map", "[vout]", "-map", "[aout]", "-t", f"{TARGET_S}",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "veryfast", "-crf", "21",
             "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", str(out)]
    subprocess.run(args, check=True)


# ------------------------------------------------------------------ thao tác trên trình duyệt
class Tour:
    def __init__(self, page: Page, api: str, web: str, voice: dict | None):
        self.p, self.api, self.web, self.voice = page, api.rstrip("/"), web.rstrip("/"), voice
        self.t0 = time.monotonic()
        self.track: list[tuple[float, Path]] = []
        self.tokens: dict[str, str] = {}

    def wait(self, s: float):
        self.p.wait_for_timeout(int(s * 1000))

    def say(self, key: str, extra: float = 0.4):
        """Phát một câu: phụ đề hiện, ghi mốc thời gian cho giọng đọc, chờ đủ độ dài câu."""
        text = LINES[key]
        self.p.evaluate("t => window.__sub && window.__sub(t)", text)
        if self.voice:
            path, d = self.voice[key]
            self.track.append((time.monotonic() - self.t0, path))
        else:
            d = max(2.4, len(text) / 15)
        self.wait(d + extra)

    def quiet(self):
        self.p.evaluate("() => window.__sub && window.__sub('')")

    def card(self, step: str, title: str, desc: str = "", hold: float = 2.4):
        self.quiet()
        self.p.evaluate("([a,b,c]) => window.__card && window.__card(a,b,c)", [step, title, desc])
        self.wait(hold)
        self.p.evaluate("() => window.__cardOff && window.__cardOff()")
        self.wait(0.45)

    def hl(self, loc, hold: float = 0.8):
        loc.scroll_into_view_if_needed()
        loc.evaluate("el => { el.style.outline='3px solid #e5489d'; el.style.outlineOffset='3px'; }")
        self.wait(hold)
        try:
            loc.evaluate("el => { el.style.outline=''; }")
        except Exception:
            pass

    def click(self, loc, hold: float = 0.6):
        self.hl(loc, hold)
        loc.click()

    def tab(self, name: str):
        self.click(self.p.locator("aside.side button", has_text=name).first, 0.3)
        self.wait(0.7)

    def dismiss_alerts(self):
        self.p.evaluate("document.querySelectorAll('.inc-alert .x').forEach(b => b.click())")
        for b in self.p.locator(".inc-alert button", has_text="Để sau").all():
            try:
                b.click()
            except Exception:
                pass

    # --- tài khoản và API
    def login_token(self, user: str, password: str) -> str:
        if user not in self.tokens:
            req = urllib.request.Request(self.api + "/api/auth/login", method="POST", headers={"Content-Type": "application/json"},
                                         data=json.dumps({"username": user, "password": password}).encode())
            self.tokens[user] = json.loads(urllib.request.urlopen(req, timeout=30).read())["token"]
        return self.tokens[user]

    def become(self, user: str, password: str):
        """Đổi vai: gán token của tài khoản rồi tải lại dashboard."""
        tok = self.login_token(user, password)
        self.p.evaluate("t => localStorage.setItem('secops_token', t)", tok)
        self.p.goto(self.web + "/dashboard/")
        self.p.wait_for_selector("aside.side")
        self.wait(0.8)
        self.dismiss_alerts()

    def call(self, user: str, method: str, path: str, body=None):
        req = urllib.request.Request(self.api + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.tokens[user]}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")

    def find_incident(self, user: str, timeout_s: float = 90) -> int | None:
        """Hỏi API tới khi sự cố của chiến dịch xuất hiện; trả id sự cố rủi ro cao nhất."""
        end = time.time() + timeout_s
        while time.time() < end:
            try:
                incs = [i for i in self.call(user, "GET", "/api/incidents")
                        if "SRV-FILE01" in (i.get("title") or "") or "chuỗi" in (i.get("title") or "")]
                if incs:
                    return max(incs, key=lambda i: i.get("risk", 0))["id"]
            except Exception:
                pass
            time.sleep(1)
        return None

    # --- công cụ tấn công
    def scenario(self, sid: str, show: float = 2.0, lines: tuple[str, ...] = (), until: str = ""):
        """Sang công cụ tấn công (chương trình riêng, cổng 8800), bấm kịch bản, đọc lời thoại trong lúc chạy.
        until = selector CSS: chỉ chờ tới khi thấy phần tử đó (không chờ kịch bản chạy xong)."""
        self.dismiss_alerts()
        self.p.goto(ATTACK)
        self.p.wait_for_selector(".atk")
        sel = until or ".ok, .s5"
        n0 = self.p.locator(sel).count()
        self.click(self.p.locator(f".atk[data-id={sid}]"), 0.6)
        for k in lines:
            self.say(k)
        self.p.wait_for_function("([s, n]) => document.querySelectorAll(s).length > n", arg=[sel, n0], timeout=180_000)
        self.wait(show)

    # --- hàng đợi duyệt
    def queue_click(self, title_re: str, button: str, hold: float = 0.6) -> bool:
        card = self.p.locator(".card", has=self.p.get_by_text(re.compile(title_re))).filter(
            has=self.p.get_by_role("button", name=button)).first
        if not card.count():
            return False
        self.click(card.get_by_role("button", name=button), hold)
        self.wait(0.5)
        return True


PROPOSALS = (r"^Chặn IP", r"^Vô hiệu tài khoản AD", r"^Cô lập máy")
INFRA = (r"^Vô hiệu tài khoản AD", r"^Cô lập máy")   # việc tác động hạ tầng: cần Quản lý ATTT
INC_ROW = re.compile("SRV-FILE01|chuỗi")


def run(a) -> Path | None:
    OUT.mkdir(parents=True, exist_ok=True)
    vid_dir = OUT / "raw"
    shutil.rmtree(vid_dir, ignore_errors=True)
    voice = None
    if not a.no_voice:
        print("Đang tạo giọng đọc (Edge TTS)...")
        voice = make_voice()
        print(f"  {len(voice)} câu, tổng {sum(d for _, d in voice.values()):.0f} giây lời thoại")
    # dọn trạng thái demo trước khi quay
    urllib.request.urlopen(ATTACK + "/config", timeout=10)   # công cụ tấn công phải đang chạy (TAN-CONG-DEMO.bat)
    pre = Tour.__new__(Tour)
    pre.api, pre.tokens = a.api.rstrip("/"), {}
    lead_tok = pre.login_token(a.lead, a.lead_pw)
    urllib.request.urlopen(urllib.request.Request(pre.api + "/api/reset", method="POST", headers={"Authorization": f"Bearer {lead_tok}"}), timeout=30)
    urllib.request.urlopen(urllib.request.Request(ATTACK + "/reset", method="POST", data=b"{}", headers={"Content-Type": "application/json"}), timeout=60)
    time.sleep(3)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=a.headless, args=[f"--window-size={W},{H + 90}"])
        ctx = browser.new_context(viewport={"width": W, "height": H}, locale="vi-VN",
                                  record_video_dir=str(vid_dir), record_video_size={"width": W, "height": H})
        ctx.add_init_script(OVERLAY_JS)
        page = ctx.new_page()
        page.set_default_timeout(60_000)
        t = Tour(page, a.api, a.web, voice)
        t.tokens.update(pre.tokens)
        t.login_token(a.t2, a.t2_pw)

        # ---------------------------------------------------------------- 0. Mở đầu
        page.goto(a.web)
        t.wait(0.5)
        t.card("MoMo Tech Contest 2026", "Hệ thống đa tác tử SecOps", "Phát hiện, điều tra và xử lý sự cố cho đội An ninh thông tin của ví điện tử", 1.8)
        t.say("intro")

        # ---------------------------------------------------------------- 1. Đội giám sát, tổng quan
        t.become(a.t1, a.t1_pw)
        t.card("Bước 1 · Đội giám sát", "Giám sát", "Người giám sát theo dõi cảnh báo", 1.5)
        t.say("tier1")

        # ---------------------------------------------------------------- 2. Tấn công
        t.card("Bước 2", "Chiến dịch tấn công nhiều bước", "Từ API ví tới AD rồi mã hóa máy chủ", 1.5)
        t.scenario("campaign", 0.3, ("attack1", "attack2"))
        page.goto(a.web + "/dashboard/")
        page.wait_for_selector("aside.side")

        # ---------------------------------------------------------------- 3. Sự cố (hỏi API, không chờ popup)
        inc_id = t.find_incident(a.t2)
        t.dismiss_alerts()
        t.say("alert")
        t.tab("Sự cố")
        t.click(page.locator(".click", has_text=INC_ROW).first, 0.3)
        t.wait(0.8)
        if inc_id is not None:   # kích hoạt điều tra sớm bằng tài khoản Đội điều tra để đến lượt Đội điều tra đã có kết quả
            try:
                t.call(a.t2, "POST", f"/api/incidents/{inc_id}/investigate")
            except Exception as e:
                print("Không kích hoạt được điều tra sớm:", e)
        t.say("inc1")
        bd = page.locator(".risk-bd summary").first
        if bd.count():
            t.click(bd, 0.3)
        t.say("inc2")
        page.mouse.wheel(0, 600)
        t.say("inc3")

        # ---------------------------------------------------------------- 4. Đội giám sát phân loại
        t.card("Bước 3 · Đội giám sát", "Phân loại", "True positive hay false positive", 1.5)
        t.tab("Chờ duyệt")
        t.say("t1a")
        for rx in PROPOSALS:
            t.queue_click(rx, "True positive, chuyển Đội điều tra", 0.3)
        t.say("t1b")

        # ---------------------------------------------------------------- 5. Đội điều tra
        t.become(a.t2, a.t2_pw)
        t.card("Bước 4 · Đội điều tra", "Điều tra và xử lý ca nặng", "Tự duyệt việc trong thẩm quyền, chuyển việc hạ tầng lên", 1.5)
        if inc_id is not None:   # chờ kết quả điều tra (đã chạy nền từ bước 3), tối đa 15 giây
            for _ in range(15):
                try:
                    st = t.call(a.t2, "GET", f"/api/incidents/{inc_id}/investigation").get("status")
                except Exception:
                    break
                if st not in ("running", "queued"):
                    break
                time.sleep(1)
        t.tab("Sự cố")
        row = page.locator(".click", has_text=INC_ROW).first
        if row.count():
            t.click(row, 0.4)
            t.wait(1.2)
            inv = page.get_by_role("heading", name="Điều tra thêm")
            if inv.count():
                inv.first.scroll_into_view_if_needed()
                t.wait(0.5)
        t.say("t2b")
        t.tab("Chờ duyệt")
        t.queue_click(r"^Chặn IP", "Duyệt", 0.3)
        for rx in INFRA:
            t.queue_click(rx, "True positive, chuyển Quản lý ATTT", 0.3)
        t.say("t2c")

        # ---------------------------------------------------------------- 6. Quản lý ATTT duyệt
        t.become(a.lead, a.lead_pw)
        t.card("Bước 5 · Quản lý ATTT", "Quản lý duyệt việc hạ tầng", "Vô hiệu tài khoản AD, cô lập máy", 1.5)
        t.tab("Chờ duyệt")
        t.say("t3a")
        for rx in INFRA:
            t.queue_click(rx, "Duyệt", 0.3)
        t.say("t3b")

        # ---------------------------------------------------------------- 7. Thử lại (chỉ chờ tới dòng 403) và nhật ký
        t.scenario("campaign", 0.8, ("retry",), until=".s4")
        page.goto(a.web + "/dashboard/")
        page.wait_for_selector("aside.side")
        t.dismiss_alerts()
        t.tab("Nhật ký")
        t.say("audit")

        # ---------------------------------------------------------------- 8. Lỗ hổng và IOC
        t.card("Bước 6", "Phòng thủ", "Lỗ hổng, điểm ưu tiên, vòng đời vá, IOC", 1.5)
        t.tab("Lỗ hổng")
        t.click(page.locator("tr.click").first, 0.3)
        t.wait(0.8)
        page.evaluate("""() => { const el = [...document.querySelectorAll('b')].find(x => /^Điểm ưu tiên \\d/.test(x.textContent));
                                 if (el) el.closest('div.mt').scrollIntoView({block: 'center', behavior: 'smooth'}); }""")
        t.say("vuln")
        t.say("vuln3")
        t.tab("Danh sách IOC")
        t.say("ioc")

        # ---------------------------------------------------------------- 9. Kết
        t.tab("Tổng quan")
        t.quiet()
        page.evaluate("([a,b,c]) => window.__card && window.__card(a,b,c)",
                      ["Kết quả đo", "310/310 vụ tấn công được phát hiện", "Bốn bộ dữ liệu · precision 0,63–0,73 · mọi hành động qua người duyệt"])
        t.wait(0.8)
        t.say("end1")
        t.say("end2")
        left = TARGET_S - 0.3 - (time.monotonic() - t.t0)
        if left > 0:
            t.wait(left)
        else:
            print(f"[!] Video dài hơn {TARGET_S} giây khoảng {-left:.1f} giây")
        track = t.track
        video = page.video.path() if page.video else None
        ctx.close()
        browser.close()

    if not video:
        return None
    webm = Path(video)
    mp4 = OUT / f"demo-secops-{datetime.now().strftime('%Y%m%d-%H%M')}.mp4"
    try:
        mux(webm, track, mp4)
        print(f"Video {duration(mp4):.0f} giây, {len(track)} câu thoại, nhạc nền tổng hợp")
        return mp4
    except Exception as e:
        print("Không ghép được âm thanh:", e)
        dst = mp4.with_suffix(".webm")
        shutil.copy(webm, dst)
        return dst


def _env(key: str) -> str:
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith(key + "="):
                return line.split("=", 1)[1].strip().strip('"')
    return ""


def main():
    ops = _env("OPS_PASSWORD")
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://127.0.0.1:8000")
    ap.add_argument("--api", default="")
    ap.add_argument("--lead", default=_env("LEAD_USERNAME") or "lead_sec_ops")
    ap.add_argument("--lead-pw", default=os.getenv("DEMO_PASS") or _env("LEAD_PASSWORD") or ops)
    ap.add_argument("--t2", default=_env("INVESTIGATOR_USERNAME") or "soc_investigator")
    ap.add_argument("--t2-pw", default=_env("INVESTIGATOR_PASSWORD") or ops)
    ap.add_argument("--t1", default=_env("OPS_USERNAME") or "devops")
    ap.add_argument("--t1-pw", default=ops)
    ap.add_argument("--no-voice", action="store_true", help="không dùng giọng đọc (không cần mạng)")
    ap.add_argument("--headless", action="store_true")
    a = ap.parse_args()
    a.api = a.api or a.web
    t0 = time.time()
    out = run(a)
    print(f"Xong sau {time.time() - t0:.0f} giây. Video: {out}")


if __name__ == "__main__":
    main()
