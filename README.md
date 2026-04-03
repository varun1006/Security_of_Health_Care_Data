# Security_of_Health_Care_Data
A full-stack Node.js web application for secure healthcare file sharing with built-in file integrity verification. Users can upload, share, and verify the integrity of sensitive healthcare documents, with email notifications and password-protected authentication.

 Features

- User Authentication — Secure login/registration with bcrypt password hashing
- File Upload & Storage — Healthcare files stored securely using MongoDB GridFS
- File Integrity Checking — Cryptographic hashing (via Node.js crypto) to detect file tampering
- Email Notifications — Automated alerts via Nodemailer when files are shared or accessed
-  File Compression — ZIP support using adm-zip and archiver
- Timestamps — File activity tracked with moment.js
- Session Management — Persistent sessions with express-session and flash messages
- Templated UI — Server-side rendered views using EJS

Tech Stack
LayerTechnology -> BackendNode.js, Express.js
Database -> MongoDB, Mongoose
File -> StorageMongoDB GridFS (multer-gridfs-storage)
Templating -> EJS 
Authentication -> bcrypt, express-session
File -> IntegrityNode.js crypto module
Email -> Nodemailer
Dev Tools -> Nodemon, dotenv

How File Integrity Works
File Upload → Generate SHA hash → Store hash in DB
                                        ↓
File Access → Re-compute hash → Compare with stored hash
                                        ↓
                           ✅ Intact  /  ⚠️ Tampered
When a file is uploaded, a cryptographic hash (SHA-256) is computed and stored. On every access, the hash is recomputed and compared — any mismatch indicates the file has been altered.
