// 核心算法自测（不需要浏览器）：node tests/core_vectors.js
// 从 index.html 里抽出内联脚本，用 Node 标准库对照 RFC 6238 官方测试向量与边界用例。
const fs = require("fs");
const path = require("path");
const os = require("os");

const htmlPath = path.join(__dirname, "..", "index.html");
const html = fs.readFileSync(htmlPath, "utf8");
// 页面里有两段内联脚本：第一段是内联的二维码解码库 jsQR，第二段才是 TOTP 核心逻辑
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((x) => x[1]);
const core = scripts.find((x) => x.includes("function totpAt"));
if (!core) { console.error("未找到 TOTP 核心脚本"); process.exit(1); }
const tmp = path.join(os.tmpdir(), "2fa_core_under_test_" + process.pid + ".js");
fs.writeFileSync(tmp, core);
const api = require(tmp);
fs.unlinkSync(tmp);

const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32enc(buf) {
  let bits = "";
  for (const x of buf) bits += x.toString(2).padStart(8, "0");
  let out = "";
  for (let i = 0; i < bits.length; i += 5) out += A[parseInt(bits.slice(i, i + 5).padEnd(5, "0"), 2)];
  return out;
}
const key20 = b32enc(Buffer.from("12345678901234567890"));
const key32 = b32enc(Buffer.from("12345678901234567890123456789012"));
const key64 = b32enc(Buffer.from("1234567890123456789012345678901234567890123456789012345678901234"));

let pass = 0, fail = 0;
function check(name, ok, extra) {
  if (ok) { pass++; console.log("  ok  " + name); }
  else { fail++; console.log("FAIL  " + name + (extra ? " · " + extra : "")); }
}

// RFC 6238 附录 B：时间(秒) → [SHA1, SHA256, SHA512]（8 位）
const vectors = [
  [59, "94287082", "46119246", "90693936"],
  [1111111109, "07081804", "68084774", "25091201"],
  [1111111111, "14050471", "67062674", "99943326"],
  [1234567890, "89005924", "91819424", "93441116"],
  [2000000000, "69279037", "90698825", "38618901"],
  [20000000000, "65353130", "77737706", "47863826"]
];
for (const [t, s1, s256, s512] of vectors) {
  check("RFC6238 t=" + t + " SHA1", api.totpAt(api.base32Decode(key20), t, 8, 30, "SHA1") === s1);
  check("RFC6238 t=" + t + " SHA256", api.totpAt(api.base32Decode(key32), t, 8, 30, "SHA256") === s256);
  check("RFC6238 t=" + t + " SHA512", api.totpAt(api.base32Decode(key64), t, 8, 30, "SHA512") === s512);
}

// 常用 6 位
check("t=59 6 位 SHA1", api.totpAt(api.base32Decode(key20), 59, 6, 30, "SHA1") === "287082");

// Base32 容错与拒绝
check("小写/空格/横线/填充符 可正常解析", api.base32Decode("jbsw y3dp-ehpk3pxp====").length === 10);
const rejects = [
  ["非法字符 1", () => api.base32Decode("JBSWY3DPEHPK3PX1")],
  ["非法字符 0", () => api.base32Decode("JBSWY3DPEHPK3PX0")],
  ["长度余数 1", () => api.base32Decode("JBSWY3DPEHPK3PXPA")],
  ["长度余数 3", () => api.base32Decode("JBSWY3DPEHPK3PXPABC")],
  ["末尾填充位异常", () => api.base32Decode("AB")],
  ["空密钥", () => api.base32Decode("   ")],
  ["超长密钥 2000 字符", () => api.base32Decode("A".repeat(2000))]
];
for (const [name, fn] of rejects) {
  let threw = false;
  try { fn(); } catch (e) { threw = true; }
  check("拒绝：" + name, threw);
}
check("256 字符上限内可正常解析", api.base32Decode("A".repeat(256)).length === 160);

// 位数 / 周期
check("4 位输出", api.totpAt(api.base32Decode(key20), 59, 4, 30, "SHA1") === "7082");
check("10 位输出", api.totpAt(api.base32Decode(key20), 59, 10, 30, "SHA1") === "1094287082");
check("60 秒周期", api.totpAt(api.base32Decode(key20), 59, 6, 60, "SHA1") === api.totpAt(api.base32Decode(key20), 30, 6, 60, "SHA1"));

// 55/56/57/63/64/65 分块边界（哈希填充）
for (const len of [1, 20, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 200]) {
  const key = new Uint8Array(len).fill(0x61);
  const code = api.totpAt(key, 1234567890, 6, 30, "SHA1");
  check("分块边界 key 长度 " + len, /^\d{6}$/.test(code));
}

console.log("\n核心算法自测：" + pass + " 通过 / " + fail + " 失败");
process.exit(fail ? 1 : 0);