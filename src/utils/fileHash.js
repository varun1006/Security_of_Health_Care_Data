const crypto = require("crypto");
const fs = require("fs");

/** SHA-256 of a file's raw bytes (streamed, so large files are fine). Resolves to 64 hex chars. */
function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

/**
 * Checks a stored file against the hash recorded when it was uploaded.
 * status: "ok"       - hash matches
 *         "tampered" - hash differs (file changed since upload)
 *         "missing"  - file no longer exists on disk
 *         "no-hash"  - legacy record uploaded before hashing existed (cannot verify)
 */
async function verifyStoredFile(filePath, expectedHash) {
  if (!fs.existsSync(filePath)) return { status: "missing" };
  if (!expectedHash) return { status: "no-hash" };
  const actual = await sha256File(filePath);
  return actual === expectedHash ? { status: "ok", hash: actual } : { status: "tampered", expected: expectedHash, actual };
}

module.exports = { sha256File, verifyStoredFile };
