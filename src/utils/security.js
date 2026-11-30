const crypto = require("crypto");

/**
 * NoSQL-injection guard: true if any key in the object (recursively) starts with "$" or contains ".".
 * Express parses  ?email[$ne]=x  into { email: { $ne: "x" } }, which Mongo would treat as an operator.
 */
function hasMongoOperator(value) {
  if (Array.isArray(value)) return value.some(hasMongoOperator);
  if (value && typeof value === "object") {
    return Object.keys(value).some((k) => k.startsWith("$") || k.includes(".") || hasMongoOperator(value[k]));
  }
  return false;
}

/** 6-digit one-time code from a cryptographically secure source (Math.random is not). */
function generateOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

/** Random token for the email-verification link (replaces using the user's database id). */
function generateToken() {
  return crypto.randomBytes(24).toString("hex");
}

/** Random temporary password for doctor accounts created by the admin. */
function generateTempPassword() {
  return crypto.randomBytes(9).toString("base64url");
}

module.exports = { hasMongoOperator, generateOtp, generateToken, generateTempPassword };
