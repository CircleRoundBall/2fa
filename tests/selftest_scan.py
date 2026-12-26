# -*- coding: utf-8 -*-
"""2FA 验证器 · 扫码 / 传图导入自测（模拟授时源，不依赖真实网络）

用法（项目根目录下）：python3 tests/selftest_scan.py
依赖：Python 3 + Playwright（pip install playwright && playwright install chromium）。
"""
import hashlib, hmac, json, os, re, struct, sys, time
from pathlib import Path

from playwright.sync_api import sync_playwright

from browser_util import launch

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = Path(HERE, "..", "index.html").resolve().as_uri()
T0 = 1797731400000
KEY = "JBSWY3DPEHPK3PXP"
FIX = os.path.join(HERE, "fixtures") + os.sep

def b32dec(s):
    A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    bits = "".join(format(A.index(c), "05b") for c in s)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))

def totp(key_b32, epoch_s, digits=6, period=30, alg="sha1"):
    c = int(epoch_s // period)
    d = hmac.new(b32dec(key_b32), struct.pack(">Q", c), getattr(hashlib, alg)).digest()
    o = d[-1] & 0x0F
    return str((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)).zfill(digits)

def ok_set(key, digits=6, period=30, alg="sha1"):
    base = T0 // (period * 1000)
    return {totp(key, (base + i) * period, digits, period, alg) for i in (-1, 0, 1)}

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
window.__stored = 0;
try { localStorage.setItem = function(){ window.__stored++; }; localStorage.clear = function(){}; } catch(e){}
"""

done = []
def check(name, ok, extra=""):
    done.append((name, ok))
    print(("PASS  " if ok else "FAIL  ") + name + (("  · " + str(extra)) if extra else ""))

with sync_playwright() as p:
    br = launch(p)
    ctx = br.new_context(viewport={"width": 390, "height": 844}, timezone_id="Asia/Shanghai")
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler)
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.on("console", lambda m: errs.append("console:" + m.text) if m.type == "error" else None)
    pg.goto(FILE)
    pg.wait_for_timeout(1400)

    def upload(name):
        pg.set_input_files("#qrFileInput", FIX + name)
        pg.wait_for_timeout(700)

    check("扫码面板默认隐藏", pg.is_hidden("#scanPanel"))
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(200)
    check("点“扫码 / 传图导入”展开面板", pg.is_visible("#scanPanel") and pg.get_attribute("#scanOpenBtn", "aria-expanded") == "true")

    # 标准 otpauth 二维码
    upload("valid_std.png")
    v = pg.input_value("#tokenInput"); c = pg.inner_text("#codeText").strip()
    check("上传标准 otpauth 二维码 → 填入并出正确 6 位码", v.startswith("otpauth://totp/") and c in ok_set(KEY), f"{c} · {v[:50]}")
    check("成功后自动收起面板并提示", pg.is_hidden("#scanPanel") and "已从二维码识别并填入" in pg.inner_text("#copiedText"), pg.inner_text("#copiedText"))
    check("服务商/账号显示在状态栏", "Acme Co" in pg.inner_text("#statusText"), pg.inner_text("#statusText"))

    # 非默认参数二维码：8 位 / 60 秒 / SHA256
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    upload("valid_8_60_256.png")
    c2 = pg.inner_text("#codeText").strip(); st2 = pg.inner_text("#statusText").strip()
    check("上传 8位/60秒/SHA256 二维码 → 参数自动带入并出正确码", bool(re.fullmatch(r"\d{8}", c2)) and c2 in ok_set(KEY, 8, 60, "sha256") and "每 60 秒换一次" in st2 and "SHA256" in st2, f"{c2} · {st2}")

    # 普通文字二维码 → 拒绝，原内容不变
    before = pg.input_value("#tokenInput")
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    upload("random_text.png")
    msg = pg.inner_text("#scanStatus").strip()
    check("普通文字二维码 → 拒绝并说明，原输入不变", "不是 otpauth" in msg and pg.input_value("#tokenInput") == before and pg.is_visible("#scanPanel"), msg[:40])

    # 无二维码图片
    upload("no_qr.png")
    msg = pg.inner_text("#scanStatus").strip()
    check("没有二维码的图片 → 提示没找到", "没在图片里找到二维码" in msg, msg[:36])

    # 批量迁移二维码
    upload("otpauth_migration.png")
    msg = pg.inner_text("#scanStatus").strip()
    check("Google 批量迁移二维码 → 明确不支持", "批量迁移" in msg, msg[:34])

    # HOTP 链接 → 填入但主区报不支持
    upload("hotp.png")
    v = pg.input_value("#tokenInput")
    msg = pg.inner_text("#scanStatus").strip(); err = pg.inner_text("#errorText").strip(); code = pg.inner_text("#codeText").strip()
    check("HOTP 二维码 → 填入并报“只支持 TOTP”，不出码", v.startswith("otpauth://hotp/") and "只支持 TOTP" in msg and "只支持 TOTP" in err and code == "------", f"{msg[:40]} | {err[:20]}")

    # 坏密钥链接
    upload("bad_secret.png")
    msg = pg.inner_text("#scanStatus").strip()
    check("密钥非法的二维码 → 说明无法使用原因", "二维码已识别，但无法使用" in msg and ("A–Z" in msg or "密钥" in msg), msg[:44])

    # 大截图
    upload("big_screenshot.png")
    v = pg.input_value("#tokenInput"); c = pg.inner_text("#codeText").strip()
    check("1600×2000 的大截图里的小二维码也能识别", v.startswith("otpauth://totp/Acme") and c in ok_set(KEY), c)

    # 透明底
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    upload("transparent.png")
    c = pg.inner_text("#codeText").strip()
    check("透明底二维码 PNG 可识别", c in ok_set(KEY), c)

    # 关闭按钮 / Esc
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    pg.click("#scanCloseBtn"); pg.wait_for_timeout(150)
    check("“关闭”按钮收起面板", pg.is_hidden("#scanPanel"))
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    pg.keyboard.press("Escape"); pg.wait_for_timeout(150)
    check("Esc 键收起面板", pg.is_hidden("#scanPanel"))

    # ===== 电脑端截图：Ctrl+V 粘贴 / 粘贴按钮 / 拖拽 =====
    import base64
    STD_B64 = base64.b64encode(open(FIX + "valid_std.png", "rb").read()).decode()
    NOQR_B64 = base64.b64encode(open(FIX + "no_qr.png", "rb").read()).decode()
    MAKE_FILE = """(b64, mime) => {
        const bin = atob(b64); const arr = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
        return new File([arr], "shot.png", { type: mime || "image/png" });
    }"""

    def fire_paste(b64, mime="image/png"):
        return pg.evaluate("(args) => { const f = (" + MAKE_FILE + ")(args[0], args[1]); const dt = new DataTransfer(); dt.items.add(f);"
                           " const ev = new Event('paste', {bubbles:true, cancelable:true}); Object.defineProperty(ev, 'clipboardData', {value: dt});"
                           " document.body.dispatchEvent(ev); return ev.defaultPrevented; }", [b64, mime])

    # 1) 面板关着时直接 Ctrl+V 粘贴截图 → 自动展开面板、识别、填入、出码、收起
    pg.click("#tokenInput"); pg.fill("#tokenInput", ""); pg.wait_for_timeout(100)
    prev = fire_paste(STD_B64)
    pg.wait_for_timeout(800)
    v = pg.input_value("#tokenInput"); c = pg.inner_text("#codeText").strip()
    check("面板关闭时直接 Ctrl+V 粘贴截图 → 自动识别、填入并出正确码",
          prev is True and v.startswith("otpauth://totp/Acme") and c in ok_set(KEY) and pg.is_hidden("#scanPanel") and "已从二维码识别并填入" in pg.inner_text("#copiedText"),
          f"{c} · {v[:44]}")

    # 2) 纯文字粘贴不被拦截（不影响往输入框粘密钥）
    r = pg.evaluate("""() => { const dt = new DataTransfer(); dt.setData('text/plain', 'JBSWY3DPEHPK3PXP');
        const ev = new Event('paste', {bubbles:true, cancelable:true}); Object.defineProperty(ev, 'clipboardData', {value: dt});
        document.body.dispatchEvent(ev); return ev.defaultPrevented; }""")
    check("剪贴板是文字时粘贴不被拦截（照常往输入框粘密钥）", r is False and pg.input_value("#tokenInput") == v)

    # 3) 粘贴没有二维码的图片 → 展开面板并提示没找到，原输入不变
    fire_paste(NOQR_B64); pg.wait_for_timeout(700)
    msg = pg.inner_text("#scanStatus").strip()
    check("粘贴没二维码的图片 → 展开面板提示没找到，原输入不变",
          pg.is_visible("#scanPanel") and "没在图片里找到二维码" in msg and pg.input_value("#tokenInput") == v, msg[:36])

    # 4) 「粘贴截图（Ctrl+V）」按钮：stub navigator.clipboard.read 模拟剪贴板里有一张 PNG 截图
    def stub_clip(mode, b64=""):
        pg.evaluate("""(args) => { const mode = args[0]; const b64 = args[1];
            const toBlob = () => { const bin = atob(b64); const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i); return new Blob([arr], {type:'image/png'}); };
            Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
                writeText: async () => {},
                read: async () => {
                    if (mode === 'deny') { const e = new Error('denied'); e.name = 'NotAllowedError'; throw e; }
                    if (mode === 'image') return [{ types: ['image/png'], getType: async () => toBlob() }];
                    if (mode === 'text') return [{ types: ['text/plain'], getType: async () => new Blob(['hello'], {type:'text/plain'}) }];
                    return [];
                } } }); }""", [mode, b64])

    pg.fill("#tokenInput", ""); pg.wait_for_timeout(100)
    check("面板里有「粘贴截图（Ctrl+V）」按钮", pg.is_visible("#qrPasteBtn") and "Ctrl+V" in pg.inner_text("#qrPasteBtn"), pg.inner_text("#qrPasteBtn"))
    stub_clip("image", STD_B64)
    pg.click("#qrPasteBtn"); pg.wait_for_timeout(800)
    v = pg.input_value("#tokenInput"); c = pg.inner_text("#codeText").strip()
    check("点“粘贴截图”按钮读取剪贴板图片 → 识别、填入并出正确码",
          v.startswith("otpauth://totp/Acme") and c in ok_set(KEY) and pg.is_hidden("#scanPanel"), c)

    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    stub_clip("empty")
    pg.click("#qrPasteBtn"); pg.wait_for_timeout(400)
    msg = pg.inner_text("#scanStatus").strip()
    check("剪贴板为空 → 提示先截图再粘贴", "剪贴板里没有图片" in msg and pg.is_visible("#scanPanel"), msg[:34])

    stub_clip("text")
    pg.click("#qrPasteBtn"); pg.wait_for_timeout(400)
    msg = pg.inner_text("#scanStatus").strip()
    check("剪贴板只有文字没有图片 → 同样提示没有图片", "剪贴板里没有图片" in msg, msg[:30])

    stub_clip("deny")
    pg.click("#qrPasteBtn"); pg.wait_for_timeout(400)
    msg = pg.inner_text("#scanStatus").strip()
    check("浏览器拒绝读剪贴板 → 提示改用 Ctrl+V 或选文件", "没有允许读取剪贴板" in msg and "Ctrl+V" in msg, msg[:34])

    # 5) 拖拽截图文件：面板关着也自动展开并识别
    def fire_drag(kind, b64, mime="image/png"):
        return pg.evaluate("(args) => { const kind = args[0]; const f = (" + MAKE_FILE + ")(args[1], args[2]);"
                           " const dt = new DataTransfer(); dt.items.add(f);"
                           " const ev = new Event(kind, {bubbles:true, cancelable:true}); Object.defineProperty(ev, 'dataTransfer', {value: dt});"
                           " document.body.dispatchEvent(ev); return ev.defaultPrevented; }", [kind, b64, mime])

    pg.click("#scanCloseBtn"); pg.wait_for_timeout(150)
    pg.fill("#tokenInput", ""); pg.wait_for_timeout(100)
    pg.evaluate("""() => { const dt = new DataTransfer(); dt.items.add(new File(['x'], 'a.png', {type:'image/png'}));
        const ev = new Event('dragover', {bubbles:true, cancelable:true}); Object.defineProperty(ev, 'dataTransfer', {value: dt});
        document.body.dispatchEvent(ev); }""")
    pg.wait_for_timeout(150)
    check("拖着文件经过页面 → 自动展开面板并高亮提示松开",
          pg.is_visible("#scanPanel") and "dragging" in (pg.get_attribute("#scanPanel", "class") or "") and "松开鼠标" in pg.inner_text("#scanStatus"),
          pg.inner_text("#scanStatus")[:24])
    fire_drag("drop", STD_B64)
    pg.wait_for_timeout(900)
    v = pg.input_value("#tokenInput"); c = pg.inner_text("#codeText").strip()
    check("把二维码截图拖进页面 → 识别、填入并出正确码，高亮消失面板收起",
          v.startswith("otpauth://totp/Acme") and c in ok_set(KEY) and pg.is_hidden("#scanPanel") and "dragging" not in (pg.get_attribute("#scanPanel", "class") or ""), c)

    # 6) 拖入非图片文件 → 提示不是图片，不崩溃
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    fire_drag("drop", base64.b64encode(b"not an image").decode(), "text/plain")
    pg.wait_for_timeout(400)
    msg = pg.inner_text("#scanStatus").strip()
    check("拖入非图片文件 → 提示请拖入 PNG / JPG 截图", "拖进来的不是图片" in msg and pg.is_visible("#scanPanel"), msg[:30])
    pg.click("#scanCloseBtn"); pg.wait_for_timeout(120)

    check("全程零存储写入", pg.evaluate("window.__stored") == 0)
    check("无 pageerror / console error", not errs, errs[:4])
    ctx.close()

    # ===== 权限被拒 =====
    ctx = br.new_context(viewport={"width": 390, "height": 844})
    ctx.add_init_script(INIT + "; navigator.mediaDevices.getUserMedia = function(){ const e = new Error('Permission denied'); e.name='NotAllowedError'; return Promise.reject(e); };")
    ctx.route(re.compile(r"^https://"), handler)
    pg = ctx.new_page()
    pg.goto(FILE); pg.wait_for_timeout(1200)
    pg.click("#scanOpenBtn"); pg.wait_for_timeout(150)
    pg.click("#camStartBtn"); pg.wait_for_timeout(500)
    msg = pg.inner_text("#scanStatus").strip()
    check("摄像头权限被拒 → 白话提示并建议传图", "权限被拒绝" in msg and "上传二维码图片" in msg, msg[:36])
    btn = pg.inner_text("#camStartBtn").strip()
    check("失败后按钮恢复可用", btn == "打开摄像头扫码" and not pg.get_attribute("#camStartBtn", "disabled") == "", btn)
    ctx.close()

    br.close()

fails = [x for x in done if not x[1]]
print("\n扫码自测：%d 项，通过 %d，失败 %d" % (len(done), len(done) - len(fails), len(fails)))
sys.exit(1 if fails else 0)