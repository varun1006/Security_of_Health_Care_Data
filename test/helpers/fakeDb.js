// Minimal in-memory stand-ins for the Mongoose models, so the real Express app can be tested
// without a MongoDB server. Only the query methods that src/app.js actually uses are implemented.
const path = require("path");
const { ObjectId } = require("bson");

function matches(row, query) {
  return Object.entries(query).every(([key, cond]) => {
    const value = row[key];
    if (cond && typeof cond === "object" && !(cond instanceof ObjectId)) {
      if ("$in" in cond) return cond.$in.some((c) => String(c) === String(value));
      if ("$nin" in cond) return !cond.$nin.some((c) => String(c) === String(value));
      if ("$exists" in cond) return (value !== undefined) === cond.$exists;
    }
    if (cond === undefined || cond === null) return value === undefined || value === null;
    return String(value) === String(cond);
  });
}

function makeModel(defaults = {}) {
  const rows = [];
  class Model {
    constructor(doc = {}) {
      Object.assign(this, JSON.parse(JSON.stringify(defaults)), doc);
      if (!this._id) this._id = new ObjectId();
    }
    async save() {
      if (!rows.includes(this)) rows.push(this);
      return this;
    }
    static async findOne(q) { return rows.find((r) => matches(r, q)) || null; }
    static async findById(id) { return rows.find((r) => String(r._id) === String(id)) || null; }
    static async find(q = {}) { return rows.filter((r) => matches(r, q)); }
    static async findByIdAndUpdate(id, update) {
      const row = await Model.findById(id);
      if (row) Object.assign(row, update);
      return row;
    }
    static async findOneAndUpdate(q, update) {
      const row = await Model.findOne(q);
      if (row) Object.assign(row, update);
      return row;
    }
    static async deleteMany(q) { for (const r of rows.filter((x) => matches(x, q))) rows.splice(rows.indexOf(r), 1); }
    static async deleteOne(q) { const r = rows.find((x) => matches(x, q)); if (r) rows.splice(rows.indexOf(r), 1); }
    static _rows = rows;
  }
  return Model;
}

/** Replace the app's model modules with fakes. Call BEFORE requiring src/app.js. */
function installFakeModels() {
  const fakes = {
    // Mongoose returns {} for an unset nested path (address), which the views rely on
    Users: makeModel({ verified: false, isAdmin: false, isDoctor: false, address: {} }),
    UserOTP: makeModel(),
    uploadFile: makeModel(),
    request: makeModel({ status: "pending", fileId: null, password: null }),
    keypair: makeModel(),
  };
  for (const [name, Model] of Object.entries(fakes)) {
    const file = require.resolve(path.join(__dirname, "../../src/models", name));
    require.cache[file] = { id: file, filename: file, loaded: true, exports: Model };
  }
  return fakes;
}

/** Capture outgoing email instead of sending it. Call BEFORE requiring src/app.js. */
function installFakeMailer() {
  const mails = [];
  require("nodemailer").createTransport = () => ({
    sendMail(options, cb) { mails.push(options); cb(null, { response: "250 OK (test)" }); },
  });
  return mails;
}

/** Tiny HTTP client with a cookie jar (one per simulated browser). */
function makeClient(baseUrl) {
  let cookie = "";
  async function request(method, url, { form, multipart } = {}) {
    const headers = {};
    if (cookie) headers.cookie = cookie;
    let body;
    if (form) { headers["content-type"] = "application/x-www-form-urlencoded"; body = new URLSearchParams(form).toString(); }
    if (multipart) body = multipart;
    const res = await fetch(baseUrl + url, { method, headers, body, redirect: "manual" });
    const set = res.headers.getSetCookie?.() || [];
    if (set.length) cookie = set.map((c) => c.split(";")[0]).join("; ");
    const text = await res.text();
    return { status: res.status, location: res.headers.get("location") || "", headers: res.headers, text };
  }
  return {
    get: (url) => request("GET", url),
    post: (url, form) => request("POST", url, { form }),
    upload: (url, filename, bytes) => {
      const fd = new FormData();
      fd.append("file", new Blob([bytes]), filename);
      return request("POST", url, { multipart: fd });
    },
  };
}

module.exports = { installFakeModels, installFakeMailer, makeClient };
