const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const { sha256File, verifyStoredFile } = require("../src/utils/fileHash");
const { hasMongoOperator, generateOtp, generateToken, generateTempPassword } = require("../src/utils/security");

function tmpFile(bytes) {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "hc-")), "f.bin");
  fs.writeFileSync(f, bytes);
  return f;
}

test("sha256File matches Node's crypto on binary data (incl. invalid UTF-8)", async () => {
  const bytes = Buffer.from(Array.from({ length: 5000 }, (_, i) => i % 256));
  const expected = crypto.createHash("sha256").update(bytes).digest("hex");
  assert.equal(await sha256File(tmpFile(bytes)), expected);
  assert.equal(expected.length, 64);
});

test("verifyStoredFile: ok / tampered / missing / no-hash", async () => {
  const f = tmpFile("patient record v1");
  const hash = await sha256File(f);
  assert.equal((await verifyStoredFile(f, hash)).status, "ok");
  assert.equal((await verifyStoredFile(f, undefined)).status, "no-hash");
  fs.writeFileSync(f, "patient record v2");            // someone edits the file on disk
  assert.equal((await verifyStoredFile(f, hash)).status, "tampered");
  assert.equal((await verifyStoredFile(f + ".gone", hash)).status, "missing");
});

test("bcrypt hash is salted and verifies only the right password", async () => {
  const a = await bcrypt.hash("correct horse", 10);
  const b = await bcrypt.hash("correct horse", 10);
  assert.notEqual(a, b);                                // different salt each time
  assert.ok(await bcrypt.compare("correct horse", a));
  assert.ok(!(await bcrypt.compare("wrong", a)));
});

test("hasMongoOperator flags operator injection, allows normal input", () => {
  assert.ok(hasMongoOperator({ email: { $ne: "" } }));
  assert.ok(hasMongoOperator({ a: [{ "b.c": 1 }] }));
  assert.ok(!hasMongoOperator({ email: "a@b.com", password: "pa$$word.with.dots" }));
});

test("generators: 6-digit OTP, random tokens", () => {
  for (let i = 0; i < 200; i++) assert.match(generateOtp(), /^\d{6}$/);
  assert.notEqual(generateToken(), generateToken());
  assert.ok(generateToken().length >= 48);
  assert.ok(generateTempPassword().length >= 12);
});
