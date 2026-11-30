// End-to-end test of the real Express app (routes, views, sessions, bcrypt, SHA-256, zip encryption)
// with an in-memory database and a fake mailer. Run with:  npm test
process.env.SKIP_DB = "1";
process.env.SESSION_SECRET = "test-secret";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const bcrypt = require("bcrypt");
const { installFakeModels, installFakeMailer, makeClient } = require("./helpers/fakeDb");

const db = installFakeModels();
const mails = installFakeMailer();
const app = require("../src/app");

const UPLOADS = path.join(__dirname, "../uploads");
const PYTHON = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
const havePyzipper = spawnSync(PYTHON, ["-c", "import pyzipper"]).status === 0;
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const lastMail = () => mails[mails.length - 1];
const before = new Set(fs.readdirSync(UPLOADS));

let server, base;
test.before(async () => {
  await new Promise((r) => (server = app.listen(0, r)));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => {
  server.close();
  for (const f of fs.readdirSync(UPLOADS)) if (!before.has(f)) fs.rmSync(path.join(UPLOADS, f), { force: true });
});

async function loginWithOtp(client, email, password) {
  const r = await client.post("/login", { email, password });
  assert.equal(r.status, 302, "login should redirect to OTP page");
  assert.match(r.location, /verifyOTP/);
  const otp = lastMail().html.match(/OTP: (\d{6})/)[1];
  const v = await client.post("/verifyOTP", { otp });
  assert.match(v.location, /^\/home/);
}

const PATIENT = { name: "Alice Patient", email: "alice@example.com", password: "alice-pass-1" };
const FILE_BYTES = Buffer.from(Array.from({ length: 3000 }, (_, i) => (i * 7) % 256)); // binary, not valid UTF-8
const ZIP_PASSWORD = "zip-secret-1";
const state = {};

test("accounts, bcrypt, verification and OTP login", async (t) => {
  const alice = makeClient(base);

  await t.test("rejects a too-short password", async () => {
    const r = await alice.post("/register", { ...PATIENT, password: "short", cpassword: "short" });
    assert.equal(r.status, 200);
    assert.match(r.text, /at least 8 characters/);
    assert.equal((await db.Users.find({ email: PATIENT.email })).length, 0);
  });

  await t.test("register stores a bcrypt hash and a random verification token", async () => {
    const r = await alice.post("/register", { ...PATIENT, cpassword: PATIENT.password });
    assert.equal(r.status, 302);
    const user = await db.Users.findOne({ email: PATIENT.email });
    state.alice = user;
    assert.match(user.password, /^\$2[aby]\$/);
    assert.notEqual(user.password, PATIENT.password);
    assert.ok(await bcrypt.compare(PATIENT.password, user.password));
    assert.ok(user.verifyToken && user.verifyToken.length >= 48);
    assert.match(lastMail().html, /verify\?token=[0-9a-f]{48}/);
  });

  await t.test("cannot log in before verifying email", async () => {
    const r = await alice.post("/login", { email: PATIENT.email, password: PATIENT.password });
    assert.match(r.text, /verify your email/i);
  });

  await t.test("verification by user id no longer works; operator injection is rejected", async () => {
    const r = await alice.get(`/verify?id=${state.alice._id}`);
    assert.match(r.location, /not\+verified/i);
    assert.equal(state.alice.verified, false);
    assert.equal((await alice.get("/verify?token[$ne]=x")).status, 400);
  });

  await t.test("verification with the emailed token works once", async () => {
    const r = await alice.get(`/verify?token=${state.alice.verifyToken}`);
    assert.match(r.location, /verified\+successfully/i);
    assert.equal(state.alice.verified, true);
    assert.equal(state.alice.verifyToken, undefined);
  });

  await t.test("wrong password is rejected; NoSQL operator injection gets 400", async () => {
    const r = await alice.post("/login", { email: PATIENT.email, password: "nope-nope-1" });
    assert.match(r.text, /Invalid Credentials/);
    const inj = await alice.post("/login", { "email[$ne]": "x", password: "whatever1" });
    assert.equal(inj.status, 400);
  });

  await t.test("OTP is 6 digits, and 5 wrong attempts end the login attempt", async () => {
    await alice.post("/login", { email: PATIENT.email, password: PATIENT.password });
    assert.match(lastMail().html, /OTP: \d{6}/);
    for (let i = 1; i <= 4; i++) {
      const r = await alice.post("/verifyOTP", { otp: "000000" });
      assert.match(r.text, /Invalid OTP/);
    }
    const fifth = await alice.post("/verifyOTP", { otp: "000000" });
    assert.match(fifth.location, /Too\+many/);
    const after = await alice.post("/verifyOTP", { otp: "000000" });
    assert.match(after.location, /\/login/);            // session is gone
  });

  await t.test("correct password + correct OTP logs in", async () => {
    await loginWithOtp(alice, PATIENT.email, PATIENT.password);
    assert.equal((await alice.get("/home")).status, 200);
  });
});

test("file upload hashing, download verification and tamper detection", async (t) => {
  const alice = makeClient(base);
  await loginWithOtp(alice, PATIENT.email, PATIENT.password);

  await t.test("unauthenticated upload is refused", async () => {
    const r = await makeClient(base).upload("/upload", "x.bin", FILE_BYTES);
    assert.match(r.location, /\/login/);
  });

  await t.test("upload stores the SHA-256 of the raw bytes", async () => {
    const r = await alice.upload("/upload", "scan.bin", FILE_BYTES);
    assert.match(r.location, /uploaded\+successfully/);
    const rec = (await db.uploadFile.find({ userId: state.alice._id }))[0];
    state.file = rec;
    assert.equal(rec.fileHash, sha256(FILE_BYTES));
    assert.ok(fs.existsSync(path.join(UPLOADS, rec.fileName)));
  });

  await t.test("download of an untouched file succeeds and reports its hash", async () => {
    const r = await alice.get(`/files/${state.file.fileName}`);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("x-file-sha256"), sha256(FILE_BYTES));
    assert.match(r.headers.get("content-disposition"), /scan\.bin/);
  });

  await t.test("a modified file is blocked (409), and works again once restored", async () => {
    const p = path.join(UPLOADS, state.file.fileName);
    fs.writeFileSync(p, Buffer.concat([FILE_BYTES, Buffer.from("X")]));
    const bad = await alice.get(`/files/${state.file.fileName}`);
    assert.equal(bad.status, 409);
    assert.match(bad.text, /Integrity check failed/);
    fs.writeFileSync(p, FILE_BYTES);
    assert.equal((await alice.get(`/files/${state.file.fileName}`)).status, 200);
  });

  await t.test("legacy files without a stored hash still download", async () => {
    const legacyName = crypto.randomBytes(8).toString("hex") + ".txt";
    fs.writeFileSync(path.join(UPLOADS, legacyName), "old file");
    await new db.uploadFile({ fileName: legacyName, fileOriginalName: "old.txt", userId: state.alice._id }).save();
    const r = await alice.get(`/files/${legacyName}`);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("x-file-sha256"), null);
  });
});

test("admin, doctor accounts and encrypted sharing", async (t) => {
  const adminPw = "admin-pass-1";
  await new db.Users({ name: "Admin", email: "admin@example.com", password: await bcrypt.hash(adminPw, 10), isAdmin: true, verified: true }).save();
  const admin = makeClient(base);
  const doctor = makeClient(base);
  const alice = makeClient(base);
  const DOCTOR = { name: "Dr Bob", email: "bob@example.com", mobileNumber: "5551234" };

  await t.test("POST /adddoctor without admin login is refused and creates nothing", async () => {
    const r = await makeClient(base).post("/adddoctor", DOCTOR);
    assert.match(r.location, /\/login/);
    assert.equal((await db.Users.find({ email: DOCTOR.email })).length, 0);
  });

  await t.test("admin logs in and the dashboard renders", async () => {
    const r = await admin.post("/login", { email: "admin@example.com", password: adminPw });
    assert.match(r.location, /adminDashboard/);
    assert.equal((await admin.get("/adminDashboard")).status, 200);
  });

  await t.test("admin adds a doctor: random temp password, hashed in the database", async () => {
    const r = await admin.post("/adddoctor", DOCTOR);
    assert.equal(r.status, 200);
    const doc = await db.Users.findOne({ email: DOCTOR.email });
    state.doctor = doc;
    assert.equal(doc.isDoctor, true);
    assert.match(doc.password, /^\$2[aby]\$/);
    const temp = lastMail().html.match(/Temporary password: ([^<]+)</)[1];
    assert.ok(!lastMail().html.includes("Pa$$word"));
    assert.ok(await bcrypt.compare(temp, doc.password));
    state.temp = temp;
  });

  await t.test("doctor activates via change-password (mismatch is reported, not left hanging)", async () => {
    const newPw = "doctor-pass-1";
    const mismatch = await doctor.post("/changepassword", { email: DOCTOR.email, password: state.temp, npassword: newPw, cnpassword: "different-1" });
    assert.match(mismatch.text, /do not match/);
    const ok = await doctor.post("/changepassword", { email: DOCTOR.email, password: state.temp, npassword: newPw, cnpassword: newPw });
    assert.match(ok.text, /Password changed successfully/);
    state.doctorPw = newPw;
    await loginWithOtp(doctor, DOCTOR.email, newPw);
  });

  await t.test("doctor generates a keypair and requests the patient", async () => {
    const k = await doctor.post("/generatekey", { passphrase: "docpass" });
    assert.match(k.location, /successfully/);
    const r = await doctor.get(`/request/${state.alice._id}`);
    assert.match(r.location, /Request\+sent/);
  });

  await alice.post("/login", { email: PATIENT.email, password: PATIENT.password });
  await alice.post("/verifyOTP", { otp: lastMail().html.match(/OTP: (\d{6})/)[1] });

  await t.test("sharing is refused if one of the patient's files was tampered with", async () => {
    const p = path.join(UPLOADS, state.file.fileName);
    fs.writeFileSync(p, "tampered!");
    const r = await alice.post("/accept", { email: DOCTOR.email, password: ZIP_PASSWORD });
    assert.match(decodeURIComponent(r.location), /Integrity check failed for: scan\.bin/);
    assert.equal((await db.uploadFile.find({ userId: state.doctor._id })).length, 0);
    fs.writeFileSync(p, FILE_BYTES);
  });

  await t.test("patient accepts: AES zip is created, hashed and recorded", { skip: !havePyzipper && "python3 + pyzipper not installed" }, async () => {
    const r = await alice.post("/accept", { email: DOCTOR.email, password: ZIP_PASSWORD });
    assert.match(r.location, /accepted\+successfully/);
    const rec = (await db.uploadFile.find({ userId: state.doctor._id }))[0];
    state.zip = rec;
    const zipPath = path.join(UPLOADS, rec.fileName);
    assert.ok(fs.existsSync(zipPath));
    assert.equal(rec.fileHash, sha256(fs.readFileSync(zipPath)));
    // the zip really is AES-encrypted with the patient's password and contains the original bytes
    const py = spawnSync(PYTHON, ["-c", "import pyzipper,sys,hashlib;z=pyzipper.AESZipFile(sys.argv[1]);z.setpassword(sys.argv[2].encode());print(hashlib.sha256(z.read('scan.bin')).hexdigest())", zipPath, ZIP_PASSWORD]);
    assert.equal(py.stdout.toString().trim(), sha256(FILE_BYTES));
    const wrong = spawnSync(PYTHON, ["-c", "import pyzipper,sys;z=pyzipper.AESZipFile(sys.argv[1]);z.setpassword(b'wrong');z.read('scan.bin')", zipPath]);
    assert.notEqual(wrong.status, 0);
    // no unencrypted intermediate zip left behind
    assert.equal(fs.readdirSync(UPLOADS).filter((f) => /^Alice Patient_.*(?<!P)\.zip$/.test(f)).length, 0);
    assert.equal((await db.request.findOne({ patientId: state.alice._id })).status, "accepted");
  });

  await t.test("doctor recovers the zip password with the passphrase; wrong passphrase fails", { skip: !havePyzipper && "python3 + pyzipper not installed" }, async () => {
    const good = await doctor.post("/accept", { email: PATIENT.email, passphrase: "docpass" });
    assert.equal(good.status, 200);
    assert.ok(good.text.includes(ZIP_PASSWORD));
    const bad = await doctor.post("/accept", { email: PATIENT.email, passphrase: "wrong" });
    assert.match(bad.text, /Wrong Passphrase/);
    assert.ok(!bad.text.includes(ZIP_PASSWORD));
  });

  await t.test("doctor downloads the zip with a verified hash; cannot fetch the patient's own file", { skip: !havePyzipper && "python3 + pyzipper not installed" }, async () => {
    const r = await doctor.get(`/files/${state.zip.fileName}`);
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("x-file-sha256"), state.zip.fileHash);
    const other = await doctor.get(`/files/${state.file.fileName}`);
    assert.match(other.location, /File\+not\+found/);
  });
});
