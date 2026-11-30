# Security of Healthcare Data

A Node.js / Express web app for sharing medical files between patients and doctors with strong
account security and tamper detection. Patients upload records, doctors request access, and the
patient approves by choosing a password that protects an encrypted zip of their files.

## Features
- **Accounts:** email verification (random single-use token), roles for admin, doctor and patient
- **Login:** passwords hashed with **bcrypt**; second factor via a 6-digit **email OTP** (10-minute expiry, 5 attempts)
- **File integrity:** **SHA-256** hash recorded at upload and re-checked on every download and before files are shared
- **Consent-based sharing:** the patient must approve a doctor's request
- **Encrypted hand-off:** files are zipped and **AES-encrypted**; the zip password is **RSA-encrypted** with the doctor's public key and only decryptable with the doctor's passphrase-protected private key
- **Hardening:** NoSQL-injection guard, route-level access checks, no secrets in the repo, random temporary passwords for new doctors
- **Storage:** files on local disk (`uploads/`), metadata in MongoDB

## Tech stack
Node.js, Express, EJS, MongoDB + Mongoose, bcrypt, Node `crypto` (SHA-256, RSA), Nodemailer, adm-zip, Python (`pyzipper`) for AES zips

## How it works
```
Register -> email link (random token) -> Login (bcrypt) -> OTP by email -> Dashboard
Admin adds doctor -> temporary password emailed -> doctor must change it
Doctor generates RSA key pair (private key encrypted with the doctor's passphrase)
Doctor requests patient -> patient uploads files (SHA-256 stored)
Patient accepts + chooses zip password:
    1. every file's SHA-256 is re-checked (tampered/missing file -> nothing is shared)
    2. files are zipped and AES-encrypted with the password
    3. the password is RSA-encrypted to the doctor's public key and stored on the request
Doctor enters the passphrase -> sees the password -> downloads the zip (hash checked again)
```

### File integrity (SHA-256)
On upload the server hashes the file's raw bytes (streamed) and stores the hash with the record.
Downloads, and the "accept" step, recompute the hash and compare: a mismatch blocks the download
(HTTP 409) and logs the event. Verified downloads include an `X-File-SHA256` header.

*Limit:* the hash sits in the same database as the file record, so this detects accidental corruption
and tampering with files on disk, but not an attacker who can edit both. A stronger design signs the
hash (HMAC with a key kept outside the database) or writes it to an append-only log.

## Setup
Requirements: Node 18+, MongoDB running locally, Python 3 with `pyzipper`, a Gmail account with an
[App Password](https://myaccount.google.com/apppasswords).

```bash
npm install
pip3 install pyzipper
cp .env.example .env          # fill in EMAIL, PASSWORD (app password), SESSION_SECRET
npm run create-admin -- admin@example.com "Admin Name" "a-long-password"
npm start                     # http://localhost:3000
```
`npm run dev` restarts on file changes (nodemon).

**Upgrading data from the old version** (plain-text passwords, files without hashes):
```bash
mongodump --db FileSharingIntegrityCheck      # back up first
npm run migrate
```

## Tests
```bash
npm test
```
Runs unit tests plus an end-to-end test of the real app (register, verify, OTP lockout, upload, tamper
detection, doctor onboarding, encrypted sharing and decryption) against an in-memory database, so no
MongoDB or Gmail is needed. The zip-encryption tests are skipped automatically if `pyzipper` is missing.

## Known limitations / roadmap
- Files are stored on local disk and are not encrypted at rest (only the shared zips are). **MongoDB GridFS is planned**, not implemented.
- No CSRF tokens or rate limiting beyond the OTP attempt limit; `GET /remove/:id` should become a POST
- HTTP only: for production add HTTPS and `cookie.secure`; sessions are in memory and reset on restart
- RSA uses PKCS#1 v1.5 padding; OAEP would be the modern choice
- Some routes share a module-level `msg` variable (a correctness risk under concurrent requests)
