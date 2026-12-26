#!/usr/bin/env python3
"""2FA 验证器 · 页面交互自测（模拟授时源，不依赖真实网络）

用法（项目根目录下）：python3 tests/selftest.py
依赖：Python 3 + Playwright（pip install playwright && playwright install chromium）。
"""
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

from browser_util import launch

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = Path(HERE, "..", "index.html").resolve().as_uri()
T0 = 1797731400000  # 任意 30 秒对齐的 UTC 毫秒（2026-12-20 01:50:00 UTC）
KEY = "JBSWY3DPEHPK3PXP"
K = T0 // 30000

done = []


def check(name, ok, extra=""):
    done.append((name, ok))
    print(("PASS  " if ok else "FAIL  ") + name + (("  · " + str(extra)) if extra else ""))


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


def handler(offsets=None):
    """模拟四个授时源返回 T0（可给某个源加偏移毫秒）"""
    offsets = offsets or {}

    def h(route):
        url = route.request.url
        off = 0
        for k, v in offsets.items():
            if k in url:
                off = v
        ms = T0 + off
        if "cdn-cgi/trace" in url:
            route.fulfill(status=200, headers={"access-control-allow-origin": "*"}, body="fl=1\nts=%.3f\n" % (ms / 1000))
        elif "Time/current/zone" in url:
            t = time.gmtime(ms / 1000)
            route.fulfill(status=200, headers={"access-control-allow-origin": "*"}, body=json.dumps({
                "year": t.tm_year, "month": t.tm_mon, "day": t.tm_mday, "hour": t.tm_hour,
                "minute": t.tm_min, "seconds": t.tm_sec, "milliSeconds": ms % 1000}))
        elif "api/now" in url:
            route.fulfill(status=200, headers={"access-control-allow-origin": "*"}, body=json.dumps({"unix_ms": ms}))
        else:
            route.abort()
    return h


INIT = """
window.__hidden = false;
Object.defineProperty(document, 'hidden', { get(){ return window.__hidden; }, configurable: true });
Object.defineProperty(document, 'visibilityState', { get(){ return window.__hidden ? 'hidden' : 'visible'; }, configurable: true });
window.__off = 0;
const _dn = Date.now;
Date.now = function(){ return _dn() + window.__off; };
window.__stored = 0;
try { localStorage.setItem = function(){ window.__stored++; }; localStorage.clear = function(){}; } catch(e){}
try { sessionStorage.setItem = function(){ window.__stored++; }; } catch(e){}
try { Object.defineProperty(document, 'cookie', { set(){ window.__stored++; }, get(){ return ''; } }); } catch(e){}
"""

EXPECTED6 = ok_set(KEY)


def run_offscreen(route):
    route.abort()


with sync_playwright() as p:
    br = launch(p)

    # ============ A. 主流程、安全、移动端 ============
    ctx = br.new_context(viewport={"width": 390, "height": 844}, timezone_id="Asia/Shanghai")
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler())
    pg = ctx.new_page()
    errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.on("console", lambda m: errs.append("console:" + m.text) if m.type == "error" else None)
    pg.goto(FILE)
    pg.wait_for_timeout(1500)

    st0 = pg.inner_text("#timeStatus").strip()
    check("打开页面即自动同步：状态栏写明 UTC 基准与源一致", "已同步" in st0 and "UTC" in st0 and "4/4 个源一致" in st0, st0)

    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(500)
    code = pg.inner_text("#codeText").strip()
    check("默认密钥验证码与独立实现一致", code in EXPECTED6, code)
    stt = pg.inner_text("#statusText").strip()
    check("状态栏白话写明参数：位数/频率/算法/剩余秒", all(x in stt for x in ["6 位数字", "每 30 秒换一次", "SHA1 算法", "本码还剩"]), stt)

    # 遮蔽切换
    t1 = pg.get_attribute("#tokenInput", "type")
    pg.click("#eyeBtn")
    t2 = pg.get_attribute("#tokenInput", "type")
    lbl = pg.inner_text("#eyeBtn")
    pg.click("#eyeBtn")
    t3 = pg.get_attribute("#tokenInput", "type")
    check("密钥默认遮蔽，可切换显示/隐藏", t1 == "password" and t2 == "text" and t3 == "password" and lbl == "隐藏", f"{t1}→{t2}→{t3}/{lbl}")

    # 清理拦截脚本：本段内不做跨时区
    ctx.close()

    # ============ B. 高级参数单选卡片 ============
    ctx = br.new_context(viewport={"width": 390, "height": 844}, timezone_id="Asia/Shanghai")
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler())
    pg = ctx.new_page()
    pg.goto(FILE)
    pg.wait_for_timeout(1300)
    pg.click("#advanced > summary")
    pg.wait_for_timeout(250)

    def checked(name):
        return pg.evaluate("(n) => { const e = document.querySelector('input[name=\"'+n+'\"]:checked'); return e ? e.value : null; }", name)

    d, pe, al = checked("digits"), checked("period"), checked("algo")
    check("默认勾选 6 位 / 30 秒 / SHA1", (d, pe, al) == ("6", "30", "SHA1"), f"{d}/{pe}/{al}")

    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(450)
    pg.click('input[name="digits"][value="8"]')
    pg.wait_for_timeout(400)
    c8 = pg.inner_text("#codeText").strip()
    check("勾选 8 位 → 8 位正确码", bool(re.fullmatch(r"\d{8}", c8)) and c8 in ok_set(KEY, 8), c8)

    pg.click('input[name="digits"][value="6"]')
    pg.click('input[name="period"][value="60"]')
    pg.wait_for_timeout(400)
    c60 = pg.inner_text("#codeText").strip()
    check("勾选 60 秒 → 60 秒周期正确码", c60 in ok_set(KEY, 6, 60), c60)

    pg.click('input[name="period"][value="30"]')
    pg.click('input[name="algo"][value="SHA256"]')
    pg.wait_for_timeout(400)
    c256 = pg.inner_text("#codeText").strip()
    check("勾选 SHA256 → SHA256 正确码", c256 in ok_set(KEY, 6, 30, "sha256"), c256)

    pg.click("#clearBtn")
    pg.wait_for_timeout(300)
    d, pe, al = checked("digits"), checked("period"), checked("algo")
    check("清空后参数复位默认 6/30/SHA1", (d, pe, al) == ("6", "30", "SHA1") and pg.input_value("#tokenInput") == "" and pg.inner_text("#codeText").strip() == "------", f"{d}/{pe}/{al}")

    pg.fill("#tokenInput", "otpauth://totp/Test:me?secret=JBSWY3DPEHPK3PXP&digits=4&period=30&algorithm=SHA1")
    pg.wait_for_timeout(450)
    c4 = pg.inner_text("#codeText").strip()
    locked_vis = pg.is_visible("#advLocked")
    dis = pg.evaluate("() => document.querySelector('input[name=\"digits\"]').disabled")
    check("链接 digits=4 → 自动补 4 位卡片并锁定，出 4 位正确码",
          bool(re.fullmatch(r"\d{4}", c4)) and c4 in ok_set(KEY, 4) and checked("digits") == "4" and dis and locked_vis, c4)

    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(450)
    c9 = pg.inner_text("#codeText").strip()
    dyn = pg.evaluate("() => document.querySelectorAll('.chip[data-dynamic]').length")
    check("链接之后改粘纯密钥 → 不残留链接参数，回默认 6 位", bool(re.fullmatch(r"\d{6}", c9)) and c9 in EXPECTED6, f"{c9} dyn={dyn}")

    pg.fill("#tokenInput", "otpauth://totp/Test:me?secret=JBSWY3DPEHPK3PXP&digits=4")
    pg.wait_for_timeout(400)
    pg.fill("#tokenInput", "")
    pg.wait_for_timeout(400)
    check("删空输入 → 解除锁定并移除动态卡片", pg.evaluate("() => document.querySelectorAll('.chip[data-dynamic]').length") == 0 and not pg.evaluate("() => document.querySelector('input[name=\"digits\"]').disabled"))

    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(400)
    pg.focus('input[name="digits"][value="6"]')
    pg.keyboard.press("ArrowRight")
    pg.wait_for_timeout(400)
    check("键盘方向键可切换选项（原生单选）", checked("digits") == "8", checked("digits"))
    pg.click('input[name="digits"][value="6"]')

    # 帮助折叠块：默认收起，点开可见例子
    helps = pg.locator("details.adv-help")
    check("三组参数各有“看例子”帮助，默认收起", helps.count() == 3 and all(not helps.nth(i).locator("ul").is_visible() for i in range(3)), helps.count())
    helps.nth(0).locator("summary").click()
    pg.wait_for_timeout(200)
    txt0 = helps.nth(0).inner_text()
    check("点开帮助后显示白话例子", helps.nth(0).locator("ul").is_visible() and "60 秒" in txt0 and "怎么判断" in txt0, txt0[:24])
    quick = pg.inner_text(".adv-quick")
    check("速查表覆盖三种常见情况与默认值", all(x in quick for x in ["常见情况速查", "otpauth://", "Base32 密钥", "SHA1"]), quick[:30])

    # 超长密钥
    pg.fill("#tokenInput", "A" * 2000)
    pg.wait_for_timeout(500)
    err = pg.inner_text("#errorText").strip()
    check("超长密钥被拒绝且不出码", "密钥过长" in err and pg.inner_text("#codeText").strip() == "------", err[:32])

    # 触控尺寸与字号
    dims = pg.evaluate("""() => {
      const r = id => { const e = document.getElementById(id); const b = e.getBoundingClientRect(); return [Math.round(b.width), Math.round(b.height)]; };
      return { eye: r('eyeBtn'), sync: r('syncBtn'), theme: r('themeBtn'), copy: r('copyBtn'), input: r('tokenInput'), fs: getComputedStyle(document.getElementById('tokenInput')).fontSize };
    }""")
    small = {k: v for k, v in dims.items() if isinstance(v, list) and v[1] < 32}
    check("输入框字号 ≥16px 且按钮高度 ≥32px", float(dims["fs"].replace("px", "")) >= 16 and not small, json.dumps(dims))

    # 隐藏期间时间跳变 → 锁码重校
    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(400)
    pg.click("#advanced > summary")
    pg.evaluate("window.__hidden = true; document.dispatchEvent(new Event('visibilitychange'));")
    pg.wait_for_timeout(200)
    pg.evaluate("window.__off = 40000; window.__hidden = false; document.dispatchEvent(new Event('visibilitychange'));")
    pg.wait_for_timeout(120)
    mid = pg.inner_text("#codeText").strip()
    pg.wait_for_timeout(1800)
    after = pg.inner_text("#codeText").strip()
    check("隐藏期间系统时间跳变 → 先锁码再重校恢复", mid == "------" and after in EXPECTED6, f"{mid}→{after}")

    # 离开超过 10 分钟 → 自动清空
    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(400)
    pg.evaluate("window.__hidden = true; document.dispatchEvent(new Event('visibilitychange'));")
    pg.wait_for_timeout(200)
    pg.evaluate("window.__off = 40000 + 11*60*1000; window.__hidden = false; document.dispatchEvent(new Event('visibilitychange'));")
    pg.wait_for_timeout(1500)
    st = pg.inner_text("#statusText").strip()
    check("离开超 10 分钟 → 密钥自动清空并提示", pg.input_value("#tokenInput") == "" and "自动清空" in st, st[:28])

    check("全程零存储写入", pg.evaluate("window.__stored") == 0, pg.evaluate("window.__stored"))
    check("无 pageerror / console error", not errs, errs[:3])
    ctx.close()

    # ============ C. 时区无关性 ============
    codes, utc_shown, exp_utc = {}, "", time.strftime("%H:%M:%S", time.gmtime(T0 / 1000 + 1)) + " UTC"
    for tz in ["UTC", "Asia/Shanghai", "America/New_York", "Pacific/Kiritimati", "Pacific/Niue"]:
        ctx = br.new_context(viewport={"width": 390, "height": 844}, timezone_id=tz)
        ctx.add_init_script(INIT)
        ctx.route(re.compile(r"^https://"), handler())
        pg = ctx.new_page()
        pg.goto(FILE)
        pg.wait_for_timeout(1400)
        pg.fill("#tokenInput", KEY)
        pg.wait_for_timeout(450)
        codes[tz] = pg.inner_text("#codeText").strip()
        utc_shown = pg.inner_text("#utcClock").strip()
        ctx.close()
    check("5 个时区设备验证码完全一致且正确", len(set(codes.values())) == 1 and next(iter(codes.values())) in EXPECTED6, codes)
    check("世界时间基准显示网络 UTC 时间", utc_shown in (exp_utc, time.strftime("%H:%M:%S", time.gmtime(T0 / 1000)) + " UTC"), utc_shown)

    ctx = br.new_context(viewport={"width": 390, "height": 844})
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler())
    pg = ctx.new_page()
    cdp = ctx.new_cdp_session(pg)
    cdp.send("Emulation.setTimezoneOverride", {"timezoneId": "Asia/Shanghai"})
    pg.goto(FILE)
    pg.wait_for_timeout(1400)
    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(450)
    c0 = pg.inner_text("#codeText").strip()
    cdp.send("Emulation.setTimezoneOverride", {"timezoneId": "America/Los_Angeles"})
    pg.wait_for_timeout(1000)
    c1 = pg.inner_text("#codeText").strip()
    check("运行中把时区从上海改成洛杉矶 → 验证码不变", c0 == c1 and c1 in EXPECTED6, f"{c0}→{c1}")
    pg.evaluate("window.__off = 3*3600*1000")
    pg.wait_for_timeout(1000)
    c2 = pg.inner_text("#codeText").strip()
    pg.evaluate("window.__off = -8*3600*1000")
    pg.wait_for_timeout(1000)
    c3 = pg.inner_text("#codeText").strip()
    check("本机时钟拨快 3 小时 / 拨慢 8 小时 → 验证码不变", c2 == c0 and c3 == c0, f"{c2}/{c3} 对 {c0}")
    ctx.close()

    # ============ D. 时间源多数共识 ============
    ctx = br.new_context(viewport={"width": 390, "height": 844})
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler({"daysfromepoch": 120000}))
    pg = ctx.new_page()
    pg.goto(FILE)
    pg.wait_for_timeout(1600)
    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(450)
    c = pg.inner_text("#codeText").strip()
    st = pg.inner_text("#timeStatus").strip()
    check("1 个源乱报 2 分钟 → 剔除异常源仍出正确码", c in EXPECTED6 and "3/4" in st and "剔除 1 个" in st, f"{c} · {st}")
    ctx.close()

    ctx = br.new_context(viewport={"width": 390, "height": 844})
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), handler({"daysfromepoch": 120000, "utctime.app": 120000}))
    pg = ctx.new_page()
    pg.goto(FILE)
    pg.wait_for_timeout(1600)
    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(450)
    c = pg.inner_text("#codeText").strip()
    st = pg.inner_text("#timeStatus").strip()
    check("2:2 互相矛盾 → 拒绝出码并说明", c == "------" and "互相矛盾" in st, st[:36])
    ctx.close()

    # ============ E. 完全断网 ============
    ctx = br.new_context(viewport={"width": 390, "height": 844})
    ctx.add_init_script(INIT)
    ctx.route(re.compile(r"^https://"), run_offscreen)
    pg = ctx.new_page()
    pg.goto(FILE)
    pg.wait_for_timeout(5500)
    pg.fill("#tokenInput", KEY)
    pg.wait_for_timeout(500)
    c = pg.inner_text("#codeText").strip()
    dis = pg.get_attribute("#copyBtn", "disabled")
    st = pg.inner_text("#timeStatus").strip()
    check("无网络时间 → 不出码、复制禁用、提示源数量", c == "------" and dis is not None and "时间源" in st and "没响应" in st, st[:40])
    check("断网状态下页脚/UTC 基准隐藏", not pg.is_visible("#utcLine"))
    ctx.close()

    br.close()

fails = [x for x in done if not x[1]]
print("\n页面自测：%d 项，通过 %d，失败 %d" % (len(done), len(done) - len(fails), len(fails)))
sys.exit(1 if fails else 0)