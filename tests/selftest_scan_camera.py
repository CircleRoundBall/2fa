# -*- coding: utf-8 -*-
"""2FA 验证器 · 摄像头扫码自测（Chromium 模拟摄像头）（模拟授时源，不依赖真实网络）

用法（项目根目录下）：python3 tests/selftest_scan_camera.py
依赖：Python 3 + Playwright（pip install playwright && playwright install chromium）与 ffmpeg 生成的 y4m 素材（已随仓库提供）。
"""
import hashlib, hmac, json, os, re, struct, sys, time
from pathlib import Path

from playwright.sync_api import sync_playwright

from browser_util import launch

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = Path(HERE, "..", "index.html").resolve().as_uri()
T0 = 1797731400000
FIX = os.path.join(HERE, "fixtures") + os.sep

def handler(route):
    url = route.request.url
    if "cdn-cgi/trace" in url:
        route.fulfill(status=200, headers={"access-control-allow-origin": "*"}, body="ts=%.3f\n" % (T0 / 1000))
    elif "Time/current/zone" in url:
        t = time.gmtime(T0 / 1000)
        route.fulfill(status=200, headers={"access-control-allow-origin": "*"}, body=json.dumps({
            "year": t.tm_year, "month": t.tm_mon, "day": t.tm_mday, "hour": t.tm_hour,
            "minute": t.tm_min, "seconds": t.tm_sec, "milliSeconds": 0}))
    elif "api/now" in url:
        route.fulfill(status=200, headers={"access-control-allow-origin": "*"}, body=json.dumps({"unix_ms": T0}))
    else:
        route.abort()

INIT = """
window.__hidden = false;
Object.defineProperty(document, 'hidden', { get(){ return window.__hidden; }, configurable: true });
Object.defineProperty(document, 'visibilityState', { get(){ return window.__hidden ? 'hidden' : 'visible'; }, configurable: true });
if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
  const orig = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = function(c){ return orig(c).then(function(s){ window.__stream = s; window.__streams = (window.__streams||[]).concat([s]); return s; }); };
}
window.__stored = 0;
try { localStorage.setItem = function(){ window.__stored++; }; } catch(e){}
"""

done = []
def check(name, ok, extra=""):
    done.append((name, ok))
    print(("PASS  " if ok else "FAIL  ") + name + (("  · " + str(extra)) if extra else ""))

ARGS = [
    "--use-fake-device-for-media-stream",
    "--use-fake-ui-for-media-stream",
    "--use-file-for-fake-video-capture=" + FIX + "qr.y4m",
]

with sync_playwright() as p:
    br = launch(p, ARGS)
    ctx = br.new_context(viewport={"width": 390, "height": 844}, permissions=["camera"])
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.on("console", lambda m: errs.append("console:" + m.text) if m.type == "error" else None)
    pg.goto(FILE)
    pg.wait_for_timeout(1400)

    # 1. 打开摄像头 → 自动识别出二维码 → 填入并停止摄像头
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    pg.click("#camStartBtn")
    try:
        pg.wait_for_function("() => document.getElementById('tokenInput').value.indexOf('otpauth://') === 0", timeout=12000)
        got = True
    except Exception:
        got = False
    pg.wait_for_timeout(400)
    v = pg.input_value("#tokenInput")
    code = pg.inner_text("#codeText").strip()
    st = pg.inner_text("#scanStatus").strip()
    ended = pg.evaluate("() => (window.__streams||[]).every(s => s.getTracks().every(t => t.readyState === 'ended'))")
    print("   摄像头识别结果:", repr(v[:60]), "code=", code, "status=", repr(st), "ended=", ended)
    check("摄像头扫码识别成功并填入 otpauth 链接", got and v.startswith("otpauth://totp/Acme"))
    check("摄像头识别后出正确验证码（299245）", code == "299245", code)
    check("识别成功后自动关闭面板与摄像头（轨道已停止）", pg.is_hidden("#scanPanel") and ended and pg.is_hidden("#camWrap"))

    check("全程零存储写入", pg.evaluate("window.__stored") == 0)
    check("无 pageerror / console error（含 CSP 违规）", not errs, errs[:4])
    ctx.close()
    br.close()


# ===== 用无二维码的模拟摄像头测试“保持取景 / 关闭 / 切后台”流程 =====
with sync_playwright() as p2:
    br2 = launch(p2, [
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
        "--use-file-for-fake-video-capture=" + FIX + "blank.y4m",
    ])
    ctx = br2.new_context(viewport={"width": 390, "height": 844}, permissions=["camera"])
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler)
    pg = ctx.new_page()
    errs2 = []
    pg.on("pageerror", lambda e: errs2.append(str(e)))
    pg.on("console", lambda m: errs2.append("console:" + m.text) if m.type == "error" else None)
    pg.goto(FILE); pg.wait_for_timeout(1400)

    # 2. 打开摄像头（画面里没有二维码）→ 持续识别，手动关闭按钮停止
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    pg.click("#camStartBtn"); pg.wait_for_timeout(1200)
    vis = pg.is_visible("#camWrap")
    btn_txt = pg.inner_text("#camStartBtn").strip()
    st = pg.inner_text("#scanStatus").strip()
    check("摄像头打开后显示取景画面与识别提示", vis and btn_txt == "关闭摄像头" and "正在识别" in st, f"{btn_txt} · {st[:20]}")
    pg.click("#camStartBtn"); pg.wait_for_timeout(300)
    ended = pg.evaluate("() => (window.__streams||[]).every(s => s.getTracks().every(t => t.readyState === 'ended'))")
    check("点“关闭摄像头”后画面隐藏、轨道停止、按钮复位", pg.is_hidden("#camWrap") and ended and pg.inner_text("#camStartBtn").strip() == "打开摄像头扫码")

    # 3. Esc 关闭面板同时关摄像头
    pg.click("#camStartBtn"); pg.wait_for_timeout(800)
    pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
    ended = pg.evaluate("() => (window.__streams||[]).every(s => s.getTracks().every(t => t.readyState === 'ended'))")
    check("Esc 关闭面板时同时停止摄像头", pg.is_hidden("#scanPanel") and ended)

    # 4. 页面切到后台 → 自动关摄像头
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    pg.click("#camStartBtn"); pg.wait_for_timeout(800)
    pg.evaluate("window.__hidden = true; document.dispatchEvent(new Event('visibilitychange'));")
    pg.wait_for_timeout(300)
    st_bg = pg.inner_text("#scanStatus").strip()
    pg.evaluate("window.__hidden = false; document.dispatchEvent(new Event('visibilitychange'));")
    pg.wait_for_timeout(300)
    ended = pg.evaluate("() => (window.__streams||[]).every(s => s.getTracks().every(t => t.readyState === 'ended'))")
    check("页面切到后台 → 自动关闭摄像头并提示", ended and pg.is_hidden("#camWrap") and "后台" in st_bg, st_bg[:24])
    pg.click("#scanCloseBtn"); pg.wait_for_timeout(200)

    # 5. 空白画面时不应误识别、不应写入输入框
    check("画面里没有二维码时不填入任何内容", pg.input_value("#tokenInput") == "")
    check("无 pageerror / console error（含 CSP 违规）", not errs2, errs2[:4])
    ctx.close()
    br2.close()

fails = [x for x in done if not x[1]]
print("\n摄像头扫码自测：%d 项，通过 %d，失败 %d" % (len(done), len(done) - len(fails), len(fails)))
sys.exit(1 if fails else 0)