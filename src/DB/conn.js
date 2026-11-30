require("dotenv").config();
const mongoose = require("mongoose");

const DB_URL = process.env.DB_URL || "mongodb://127.0.0.1:27017/FileSharingIntegrityCheck";

function mongoconnection() {
  mongoose
    .connect(DB_URL)
    .then(() => console.log("Database connection is Successful!!"))
    .catch((e) => console.log("Database connection Failed!!", e.message));
}

// Tests inject their own models and set SKIP_DB=1 so no real database is needed.
if (!process.env.SKIP_DB) mongoconnection();

exports.mongoconnection = mongoconnection;
