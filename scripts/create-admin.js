/**
 * Creates (or resets the password of) an admin account, with the password stored as a bcrypt hash.
 * Usage:  npm run create-admin -- admin@example.com "Admin Name" "a-long-password"
 */
require("dotenv").config();
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
const User = require("../src/models/Users");

const DB_URL = process.env.DB_URL || "mongodb://127.0.0.1:27017/FileSharingIntegrityCheck";
const [email, name, password] = process.argv.slice(2);

(async () => {
  if (!email || !name || !password || password.length < 8) {
    console.error('Usage: npm run create-admin -- <email> "<Name, letters only>" "<password, 8+ characters>"');
    process.exit(1);
  }
  await mongoose.connect(DB_URL);
  const hash = await bcrypt.hash(password, 10);
  let user = await User.findOne({ email });
  if (user) {
    user.password = hash;
    user.isAdmin = true;
    user.verified = true;
  } else {
    user = new User({ name, email, password: hash, isAdmin: true, verified: true });
  }
  await user.save();
  console.log(`Admin ready: ${email}`);
  await mongoose.disconnect();
})().catch((e) => {
  console.error("Failed:", e.message);
  process.exit(1);
});
