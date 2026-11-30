// Checks scripts/migrate.js against an in-memory database (no MongoDB needed).
process.env.SKIP_DB = "1";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
const { installFakeModels } = require("./helpers/fakeDb");

const db = installFakeModels();
mongoose.connect = async () => {};
mongoose.disconnect = async () => {};

const UPLOADS = path.join(__dirname, "../uploads");
const script = require.resolve("../scripts/migrate.js");

function runMigration() {
  return new Promise((resolve) => {
    const lines = [];
    const origLog = console.log;
    console.log = (...a) => {
      lines.push(a.join(" "));
      if (/File hashes recorded/.test(lines[lines.length - 1])) { console.log = origLog; resolve(lines); }
    };
    delete require.cache[script];
    require(script);
  });
}

test("migration hashes plain-text passwords and backfills file hashes (idempotent)", async () => {
  const name = crypto.randomBytes(8).toString("hex") + ".txt";
  fs.writeFileSync(path.join(UPLOADS, name), "legacy record");
  try {
    const old = await new db.Users({ name: "Old User", email: "old@example.com", password: "plaintext-pass" }).save();
    const already = await new db.Users({ name: "New User", email: "new@example.com", password: await bcrypt.hash("kept-pass-1", 10) }).save();
    const alreadyHash = already.password;
    const legacy = await new db.uploadFile({ fileName: name, fileOriginalName: "legacy.txt" }).save();
    await new db.uploadFile({ fileName: "gone.bin", fileOriginalName: "gone.bin" }).save();

    const first = await runMigration();
    assert.match(first.join("\n"), /Passwords hashed: 1/);
    assert.match(first.join("\n"), /File hashes recorded: 1\s+\(missing on disk: 1\)/);
    assert.ok(await bcrypt.compare("plaintext-pass", old.password));
    assert.equal(already.password, alreadyHash);                       // untouched
    assert.equal(legacy.fileHash, crypto.createHash("sha256").update("legacy record").digest("hex"));

    const second = await runMigration();
    assert.match(second.join("\n"), /Passwords hashed: 0/);           // idempotent
    assert.ok(await bcrypt.compare("plaintext-pass", old.password));  // not double-hashed
  } finally {
    fs.rmSync(path.join(UPLOADS, name), { force: true });
  }
});

test("create-admin script stores a bcrypt hash and can log in", async () => {
  process.argv = [process.argv[0], "create-admin.js", "root@example.com", "Root Admin", "a-long-password"];
  const adminScript = require.resolve("../scripts/create-admin.js");
  const logged = new Promise((resolve) => {
    const orig = console.log;
    console.log = (...a) => { if (/Admin ready/.test(a.join(" "))) { console.log = orig; resolve(); } };
  });
  delete require.cache[adminScript];
  require(adminScript);
  await logged;
  const admin = await db.Users.findOne({ email: "root@example.com" });
  assert.equal(admin.isAdmin, true);
  assert.equal(admin.verified, true);
  assert.ok(await bcrypt.compare("a-long-password", admin.password));
});
