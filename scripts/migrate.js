/**
 * One-time migration for data created by the OLD version of the app. Safe to run more than once.
 *   1. Hashes any plain-text passwords with bcrypt.
 *   2. Computes SHA-256 hashes for already-uploaded files that have none.
 *
 * Usage:  npm run migrate        (back up first:  mongodump --db FileSharingIntegrityCheck)
 *
 * Note: step 2 records each file's CURRENT hash, so it trusts the files as they are right now.
 */
require("dotenv").config();
const path = require("path");
const fs = require("fs");
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
const { sha256File } = require("../src/utils/fileHash");
const User = require("../src/models/Users");
const uploadFile = require("../src/models/uploadFile");

const DB_URL = process.env.DB_URL || "mongodb://127.0.0.1:27017/FileSharingIntegrityCheck";
const UPLOAD_DIR = path.join(__dirname, "../uploads");
const BCRYPT_HASH = /^\$2[aby]\$\d{2}\$/;

(async () => {
  await mongoose.connect(DB_URL);
  console.log("Connected to", DB_URL);

  let hashed = 0;
  for (const user of await User.find({})) {
    if (!BCRYPT_HASH.test(user.password)) {
      user.password = await bcrypt.hash(user.password, 10);
      await user.save();
      hashed++;
    }
  }
  console.log(`Passwords hashed: ${hashed}`);

  let backfilled = 0;
  let missing = 0;
  for (const file of await uploadFile.find({ fileHash: { $exists: false } })) {
    const filePath = path.join(UPLOAD_DIR, file.fileName);
    if (!fs.existsSync(filePath)) {
      missing++;
      console.warn(`  file missing on disk, skipped: ${file.fileName}`);
      continue;
    }
    file.fileHash = await sha256File(filePath);
    await file.save();
    backfilled++;
  }
  console.log(`File hashes recorded: ${backfilled}   (missing on disk: ${missing})`);

  await mongoose.disconnect();
})().catch((e) => {
  console.error("Migration failed:", e.message);
  process.exit(1);
});
