require("dotenv").config();
const express = require("express");
const app = express();
const path = require("path");
const nodemailer = require("nodemailer");
const bodyParser = require("body-parser");
const session = require("express-session");
const multer = require("multer");
const crypto = require("crypto");
const bcrypt = require("bcrypt");
const bson = require("bson");
const Admzip = require("adm-zip");
const moment = require("moment");
const { spawn } = require("child_process");
const fs = require("fs");
const { sha256File, verifyStoredFile } = require("./utils/fileHash");
const { hasMongoOperator, generateOtp, generateToken, generateTempPassword } = require("./utils/security");
require("./DB/conn");

const BCRYPT_ROUNDS = 10;
const MAX_OTP_ATTEMPTS = 5;
const MIN_PASSWORD_LENGTH = 8;

// Uploaded files are stored on local disk (multer.diskStorage). GridFS is a planned improvement.
const UPLOAD_DIR = path.join(__dirname, "../uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, UPLOAD_DIR);
  },
  filename: function (req, file, cb) {
    crypto.randomBytes(16, (err, buf) => {
      if (err) {
        return cb(err);
      }
      cb(null, buf.toString("hex") + path.extname(file.originalname));
    });
  },
});

const upload = multer({ storage });
//////
const PORT = process.env.PORT || 3000;
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
// Reject NoSQL-injection attempts such as  email[$ne]=x  before any route sees them.
app.use((req, res, next) => {
  if (hasMongoOperator(req.body) || hasMongoOperator(req.query)) {
    return res.status(400).send("Bad request");
  }
  next();
});
// app.use(methodOverride('_method'));

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
if (!process.env.SESSION_SECRET && require.main === module) {
  console.warn("SESSION_SECRET is not set: using a random one, so sessions reset on every restart.");
}
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 600000, httpOnly: true, sameSite: "lax" },
  })
);
app.use((req, res, next) => {
  if (req.session.isAuthenticated && req.session.cookie.expires < new Date()) {
    return req.session.destroy(() => {
      return res.redirect("/login?msg=Session+expired!!");
    });
  }
  next();
});
//Email Sender Transporter Start

let transporter = nodemailer.createTransport({
  host: "smtp.gmail.com",
  port: 587,
  secure: false,
  requireTLS: true,
  auth: {
    user: process.env.EMAIL,
    pass: process.env.PASSWORD,
  },
});

//Email Sender Transporter End
//Models IMPORT Start

const User = require("./models/Users");
const UserOTP = require("./models/UserOTP");
const uploadFile = require("./models/uploadFile");
const Request = require("./models/request");
const Keypair = require("./models/keypair");
//Models IMPORT END
let msg = "";

// Route guards
function requireLogin(req, res, next) {
  if (!req.session.isAuthenticated) {
    return res.redirect("/login");
  }
  next();
}
function requireAdmin(req, res, next) {
  if (!(req.session.isAuthenticated && req.session.isAdmin)) {
    return res.redirect("/login");
  }
  next();
}
// console.log(path.join(__dirname,"../public"));
const static_path = path.join(__dirname, "../public");
app.use(express.static(static_path));

app.use(express.json());
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: false }));

//Routes Start

app.get("/", async (req, res) => {
  if (!req.session.isAuthenticated) {
    return res.redirect("/login");
  } else {
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    return res.render("home.ejs", { user });
  }
});

app.get("/adminDashboard", async (req, res) => {
  if (req.session.isAuthenticated && req.session.isAdmin) {
    const doctors = await User.find({ isDoctor: true });
    const patients = await User.find({ isDoctor: false });
    msg = req.query.msg || "";
    return res.render("admindashboard.ejs", { doctors,msg,patients});
  } else {
    return res.redirect("/login");
  }
});

app.get("/adddoctor", async (req, res) => {
  if (req.session.isAuthenticated && req.session.isAdmin) {
    return res.render("adddoctor.ejs");
  } else {
    return res.redirect("/login");
  }
});

app.get("/home", async (req, res) => {
  if (!req.session.isAuthenticated) {
    return res.redirect("/login");
  } else {
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    // console.log(user);
    return res.render("home", { msg, user });
  }
});

app.get("/login", (req, res) => {
  if (req.session.isAuthenticated) {
    req.session.destroy(() => {
      return res.redirect("/login?msg=Logged+out+successfully!!");
    });
  } else {
    const msg = req.query.msg || "";
    res.render("login.ejs", { msg });
  }
});

app.get("/register", (req, res) => {
  res.render("register.ejs");
});

app.get("/verify", async (req, res) => {
  try {
    const token = req.query.token;
    if (typeof token !== "string" || !token) {
      return res.redirect("/login?msg=Email+not+verified!!");
    }
    const user = await User.findOne({ verifyToken: token });
    if (user) {
      user.verified = true;
      user.verifyToken = undefined;
      await user.save();
      return res.redirect("/login?msg=Email+verified+successfully!!");
    } else {
      return res.redirect("/login?msg=Email+not+verified!!");
    }
  } catch (error) {
    console.log(error);
  }
});

app.get("/changepassword", async (req, res) => {
  try {
    if (req.session.isAuthenticated) {
      req.session.destroy(() => {
        return res.redirect("/login?msg=Logged+out+successfully!!");
      });
    } else {
      const msg = req.query.msg || "";
      return res.render("changepassword", { msg });
    }
  } catch (error) {
    console.log(error);
  }
});

app.get("/verifyOTP", async (req, res) => {
  try {
    if (req.session.isAuthenticated) {
      const msg = "You are already logged in!!";
      const user = await User.findById(req.session.user);
      return res.render("home", { msg, user });
    }
    if (!req.session.user) {
      const msg = "Please login to continue!!";
      return res.render("login", { msg });
    }
    const msg = req.query.msg || "";
    res.render("verifyOTP", { msg });
  } catch (error) {
    console.log(error);
  }
});

app.get("/upload", async (req, res) => {
  if (!req.session.isAuthenticated) {
    return res.redirect("/login");
  } else {
    if (req.session.isDoctor) {
      return res.redirect("/patient");
    }
    const user = await User.findById(req.session.user);
    const files = await uploadFile.find({ userId: req.session.user });
    const msg = req.query.msg || "";
    return res.render("upload.ejs", { msg, user, files });
  }
});

app.get("/dashboard", async (req, res) => {
  if (!req.session.isAuthenticated) {
    return res.redirect("/login");
  } else {
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    if (user.isDoctor) {
      const requests = await Request.find({ doctorId: req.session.user });
      const patientIds = requests.map((request) => request.patientId);
      const patients = await User.find({
        _id: { $in: patientIds },
        isDoctor: false,
      });
      return res.render("dashboard", { msg, user, patients, requests });
    } else {
      const user = await User.findById(req.session.user);
      const requests = await Request.find({ patientId: req.session.user });
      const doctorIds = requests.map((request) => request.doctorId);
      const doctors = await User.find({
        _id: { $in: doctorIds },
        isDoctor: true,
      });
      // console.log(doctors);
      msg = req.query.msg || "";
      return res.render("dashboard.ejs", { msg, user,doctors,requests });
    }
  }
});

app.get("/profile", async (req, res) => {
  if (!req.session.isAuthenticated) {
    return res.redirect("/login");
  } else {
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    return res.render("profile.ejs", { msg, user });
  }
});

app.get("/patient", async (req, res) => {
  if (!req.session.isAuthenticated || !req.session.isDoctor) {
    return res.redirect("/home?msg=Access Denied!!");
  } else {
    // console.log(req.session.isDoctor);
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";

    const requests = await Request.find({ doctorId: user._id });
    const patientIds = requests.map((request) => request.patientId);
    const patients = await User.find({
      _id: { $nin: patientIds },
      isDoctor: false,
    });
    // console.log(patients);
    // console.log(requests);
    // const requests = await Request.find({ doctorId: req.session.user });
    return res.render("patient", { msg, user, patients });
  }
});

app.get("/generatekey", async (req, res) => {
  if (!req.session.isAuthenticated || !req.session.isDoctor) {
    return res.redirect("/home?msg=Access Denied!!");
  } else {
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    return res.render("generatekey", { msg, user });
  }
});

app.get("/patientprofile/:id", async (req, res) => {
  if (!req.session.isAuthenticated || !req.session.isDoctor) {
    return res.redirect("/home?msg=Access Denied!!");
  } else {
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    var id = req.params.id;
    const patientprofile = await User.findById(id);
    // console.log(patientprofile);
    return res.render("patientprofile", { msg, user, patientprofile });
  }
});

app.get("/remove/:id", async (req, res) => {
  try {
    if (!req.session.isAuthenticated || !req.session.isAdmin) {
      return res.redirect("/home?msg=Access Denied!!");
    }
    const id = req.params.id;
    const user=await User.findById(id);
    const uploadsFolderPath = path.join(__dirname, "../uploads");
    if(user.isDoctor){
      const files = await uploadFile.find({ userId: id });
      const requests = await Request.find({ doctorId: id });
      files.forEach(async (file) => {
        const filePath = path.join(uploadsFolderPath, file.fileName);
        fs.unlink(filePath, async (unlinkError) => {
          if (unlinkError) {
            console.error(`Error deleting file ${filePath}: ${unlinkError.message}`);
          }
        });
      });
      await User.deleteOne({_id:id});
      await Request.deleteMany({doctorId:id});
      await Keypair.deleteOne({userId:id});
      await uploadFile.deleteMany({userId:id});
      return res.render("admindashboard",{msg:"Doctor deleted successfully!!",doctors:await User.find({isDoctor:true}),patients:await User.find({isDoctor:false})});
    }else{
      const files = await uploadFile.find({ userId: id });
      files.forEach(async (file) => {
        const filePath = path.join(uploadsFolderPath, file.fileName);
        fs.unlink(filePath, async (unlinkError) => {
          if (unlinkError) {
            console.error(`Error deleting file ${filePath}: ${unlinkError.message}`);
          }
        });
      });
      const requests = await Request.find({ patientId: id });
      await User.deleteOne({_id:id});
      await Request.deleteMany({patientId:id});
      await uploadFile.deleteMany({userId:id});
      return res.render("admindashboard",{msg:"Patient deleted successfully!!",doctors:await User.find({isDoctor:true}),patients:await User.find({isDoctor:false})});
    }
  } catch (error) {
    console.log(error);
  }
});

app.get("/doctorprofile/:id", async (req, res) => {
  if (!req.session.isAuthenticated) {
    return res.redirect("/home?msg=Access Denied!!");
  } else {
    const id = req.params.id;
    const user = await User.findById(req.session.user);
    if (user.isDoctor) {
      const patient = await User.findById({ _id: id });
      msg = req.query.msg || "";
      const file = await uploadFile.find({ userId: user._id });
      return res.render("doctorprofile", { msg, user, patient, file });
    } else {
      const doctor = await User.findOne({ _id: id });
      msg = req.query.msg || "";
      return res.render("doctorprofile", { msg, user, doctor });
    }
  }
});

app.get("/files/:filename", async (req, res) => {
  try {
    if (!req.session.isAuthenticated) {
      return res.redirect("/login?msg=Please+login+to+continue!!");
    } else {
      const filename = req.params.filename;
      const user = await User.findById(req.session.user);
      const file = await uploadFile.findOne({
        fileName: filename,
        userId: user._id,
      });
      if (!file) {
        return res.redirect("/home?msg=File+not+found!!");
      }
      const fileOriginalName = file.fileOriginalName;
      const fileOriginal = path.join(UPLOAD_DIR, path.basename(filename));
      // Integrity check: recompute SHA-256 and compare with the hash stored at upload time.
      const check = await verifyStoredFile(fileOriginal, file.fileHash);
      if (check.status === "missing") {
        return res.redirect("/home?msg=File+not+found!!");
      }
      if (check.status === "tampered") {
        console.error(`INTEGRITY FAILURE for ${filename}: expected ${check.expected}, got ${check.actual}`);
        return res
          .status(409)
          .send("Integrity check failed: this file has been modified since it was uploaded, so the download was blocked.");
      }
      if (check.status === "ok") {
        res.set("X-File-SHA256", check.hash);
      }
      res.download(fileOriginal, fileOriginalName);
      return;
    }
  } catch (error) {
    console.log(error);
  }
});

app.get("/request/:id", async (req, res) => {
  try {
    if (!req.session.isAuthenticated || !req.session.isDoctor) {
      return res.redirect("/home?msg=Access Denied!!");
    }
    const id = req.params.id;
    const doctorId = req.session.user;
    const checkKeyPair = await Keypair.findOne({ userId: doctorId });
    if (!checkKeyPair) {
      return res.redirect("/generatekey?msg=Please+generate+keypair+first!!");
    }
    const findRequest = await Request.findOne({
      doctorId: doctorId,
      patientId: id,
    });
    if (findRequest) {
      return res.redirect("/patient?msg=Request already sent!!");
    } else {
      const request = new Request({
        doctorId: doctorId,
        patientId: id,
      });
      const requestSaved = await request.save();
      if (requestSaved) {
        return res.redirect("/patient?msg=Request+sent+successfully!!");
      } else {
        return res.redirect("/patient?msg=Request+failed!!");
      }
    }
  } catch (error) {
    console.log(error);
  }
});

app.get("/acceptreq", async (req, res) => {
  try {
    if (!req.session.isAuthenticated || req.session.isDoctor) {
      return res.redirect("/home?msg=Access Denied!!");
    }
    const patientId = req.session.user;
    const requests = await Request.find({
      patientId: patientId,
      status: "pending",
    });
    const doctorIds = requests.map((request) => request.doctorId);
    const doctors = await User.find({
      _id: { $in: doctorIds },
      isDoctor: true,
    });
    // console.log(requests);
    // console.log(doctors);
    const user = await User.findById(req.session.user);
    msg = req.query.msg || "";
    return res.render("acceptreq", { msg, user, requests, doctors });
  } catch (error) {
    console.log(error);
  }
});

app.get("/accept", async (req, res) => {
  try {
    if (!req.session.isAuthenticated) {
      return res.redirect("/home?msg=Access Denied!!");
    } else {
      msg = req.query.msg || "";
      const user = await User.findById(req.session.user);
      return res.render("acceptreq", { msg, user });
    }
  } catch (error) {
    console.log(error);
  }
});

app.post("/register", async (req, res) => {
  try {
    const name = req.body.name;
    const email = req.body.email;
    const password = req.body.password;
    const cpassword = req.body.cpassword;

    if (/^[a-zA-Z ]+$/i.test(name)) {
      if (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH) {
        msg = `Password must be at least ${MIN_PASSWORD_LENGTH} characters!!`;
        return res.render("register", { msg, name, email });
      }
      if (password === cpassword) {
        const emailCheck = await User.findOne({ email });
        if (emailCheck) {
          error = true;
          msg = "User already exists!!";
          return res.render("register", { msg });
        } else {
          const user = new User({
            name: name,
            email: email,
            password: await bcrypt.hash(password, BCRYPT_ROUNDS),
            verified: false,
            verifyToken: generateToken(),
          });
          const userRegistered = await user.save();
          if (userRegistered) {
            res.redirect(
              "/login?msg=User+registered+successfully,please+verify+your+email+to+login!!"
            );
            sendVerifyEmail(userRegistered);
          }
        }
      } else {
        error = true;
        msg = "Password not matching!!";
        return res.render("register", { msg, name, email });
      }
    } else {
      msg = "Name should only contain alphabets!!";
      return res.render("register", { msg });
    }
  } catch (error) {
    msg = "Some error occured!!";
    return res.render("register", { msg });
  }
});

app.post("/changepassword", async (req, res) => {
  try {
    const email = req.body.email;
    const password = req.body.password;
    const npassword = req.body.npassword;
    const cnpassword = req.body.cnpassword;
    if (password === npassword) {
      msg = "Old password and new password cannot be same!!";
      return res.render("changepassword", { msg });
    }
    if (npassword === cnpassword) {
      const user = await User.findOne({ email });
      if (user) {
        if (await bcrypt.compare(password, user.password)) {
          if (typeof npassword !== "string" || npassword.length < MIN_PASSWORD_LENGTH) {
            msg = `Password must be at least ${MIN_PASSWORD_LENGTH} characters!!`;
            return res.render("changepassword", { msg });
          }
          user.password = await bcrypt.hash(npassword, BCRYPT_ROUNDS);
          user.verified = true;
          await user.save();
          return res.render("login", {
            msg: "Password changed successfully!!",
          });
        } else {
          msg = "Invalid Credentials!!";
          return res.render("changepassword", { msg });
        }
      } else {
        msg = "User doesnt exists!!";
        return res.render("changepassword", { msg });
      }
    }
    msg = "New password and confirmation do not match!!";
    return res.render("changepassword", { msg });
  } catch (error) {
    console.log(error);
  }
});

app.post("/verifyOTP", async (req, res) => {
  try {
    if (!req.session.user) {
      return res.redirect("/login?msg=Please+login+to+continue!!");
    }
    const otp = String(req.body.otp || "").trim();
    const userOTP = await UserOTP.findOne({
      userId: req.session.user,
      otp: otp,
    });
    if (userOTP) {
      req.session.isAuthenticated = true;
      await UserOTP.deleteMany({ userId: req.session.user });
      const user = await User.findById(req.session.user);
      req.session.isDoctor = user.isDoctor;
      return res.redirect("/home?msg=Logged+in+successfully!!");
    } else {
      req.session.otpAttempts = (req.session.otpAttempts || 0) + 1;
      if (req.session.otpAttempts >= MAX_OTP_ATTEMPTS) {
        await UserOTP.deleteMany({ userId: req.session.user });
        return req.session.destroy(() => {
          return res.redirect("/login?msg=Too+many+wrong+OTP+attempts,+please+login+again!!");
        });
      }
      msg = "Invalid OTP!!";
      return res.render("verifyOTP", { msg });
    }
  } catch (error) {
    console.log(error);
  }
});

app.post("/login", async (req, res) => {
  try {
    const email = req.body.email;
    const password = req.body.password;
    const checkEmail = await User.findOne({ email });
    if (checkEmail) {
      if (!checkEmail.isAdmin) {
        if (await bcrypt.compare(password, checkEmail.password)) {
          if (checkEmail.verified) {
            req.session.isAuthenticated = false;
            req.session.otpAttempts = 0;
            req.session.user = checkEmail._id;
            sendOTP(checkEmail, res);
            return res.redirect("/verifyOTP?msg=OTP+sent+to+your+email!!");
          } else {
            const msg = "Please verify your email to login!!";
            return res.render("login", { msg });
          }
        } else {
          msg = "Invalid Credentials!!";
          return res.render("login", { msg });
        }
      } else {
        if (await bcrypt.compare(password, checkEmail.password)) {
          req.session.isAuthenticated = true;
          req.session.user = checkEmail._id;
          req.session.isAdmin = true;
          return res.redirect(
            "/adminDashboard?msg=Admin+Logged+in+successfully!!"
          );
        } else {
          msg = "Invalid Credentials!!";
          return res.render("login", { msg });
        }
      }
    } else {
      msg = "User doesnt exists!!";
      return res.render("login", { msg });
    }
  } catch (error) {
    msg = "Some error occured!!";
    return res.render("login", { msg });
  }
});

app.post("/profile", requireLogin, async (req, res) => {
  try {
    const name = req.body.name;
    const mobileNumber = req.body.mobileNumber;
    const address1 = req.body.address1;
    const city = req.body.city;
    const state = req.body.state;
    const country = req.body.country;
    const description = req.body.description;
    const updatedUser = await User.findByIdAndUpdate(req.session.user, {
      name,
      mobileNumber,
      address: {
        address1,
        city,
        state,
        country,
      },
      description,
    });
    if (updatedUser) {
      req.session.user = updatedUser._id;
      return res.redirect("/profile?msg=Profile+updated+successfully!!");
    } else {
      return res.redirect("/profile?msg=Profile+update+Failed!!");
    }
  } catch (error) {
    console.log(error);
  }
});

app.post("/adddoctor", requireAdmin, async (req, res) => {
  try {
    const name = req.body.name;
    const mobileNumber = req.body.mobileNumber;
    const email = req.body.email;
    const tempPassword = generateTempPassword();
    const emailCheck = await User.findOne({ email });
    if (emailCheck) {
      error = true;
      msg = "Doctor already exists!!";
      return res.render("adddoctor", { msg });
    } else {
      const user = new User({
        name: name,
        email: email,
        password: await bcrypt.hash(tempPassword, BCRYPT_ROUNDS),
        mobileNumber: mobileNumber,
        verified: false,
        isDoctor: true,
      });
      const userRegistered = await user.save();
      if (userRegistered) {
        res.render("adddoctor", { msg: "Doctor added successfully!!" });
        sendDoctorEmail(userRegistered, tempPassword);
      }
    }
  } catch (error) {
    console.log(error);
  }
});

app.post("/upload", requireLogin, upload.single("file"), async (req, res) => {
  try {
    const fileOriginalName = req.file.originalname;
    const userId = new bson.ObjectId(req.session.user);
    const filename = req.file.filename;
    const fileHash = await sha256File(req.file.path);
    const uploadfile = new uploadFile({
      fileName: filename,
      fileOriginalName: fileOriginalName,
      userId: userId,
      fileHash: fileHash,
    });
    await uploadfile.save();
    return res.redirect("/upload?msg=File+uploaded+successfully!!");
  } catch (error) {
    if (req.file) {
      fs.rm(req.file.path, { force: true }, () => {});
    }
    return res.redirect("/upload?msg=File+upload+failed!!");
  }
});

app.post("/generatekey", requireLogin, async (req, res) => {
  try {
    const userId = req.session.user;
    const passphrase = req.body.passphrase;
    const { publicKey, privateKey } = generatekeypair(passphrase);
    const checkKey = await Keypair.findOne({ userId: userId });
    if (checkKey) {
      const updatedKey = await Keypair.findByIdAndUpdate(checkKey._id, {
        publicKey: publicKey,
        privateKey: privateKey,
      });
      if (updatedKey) {
        return res.redirect("/generatekey?msg=Keypair+updated+successfully!!");
      }
      return res.redirect("/generatekey?msg=Keypair+update+Failed!!");
    } else {
      const keypair = new Keypair({
        publicKey: publicKey,
        privateKey: privateKey,
        userId: userId,
      });
      const keypairSaved = await keypair.save();
      if (keypairSaved) {
        return res.redirect(
          "/generatekey?msg=Keypair+generated+successfully!!"
        );
      }
      return res.redirect("/generatekey?msg=Keypair+generation+failed!!");
    }
  } catch (error) {
    console.log(error);
  }
});

app.post("/accept", requireLogin, async (req, res) => {
  try {
    const user = await User.findById(req.session.user);
    if (!user.isDoctor) {
      const doctorId = req.body.email;
      const patientId = req.session.user;
      const password = req.body.password;
      const patient = await User.findById(patientId);
      const doctor = await User.findOne({ email: doctorId });
      const files = await uploadFile.find({ userId: patientId });
      if (!doctor || typeof password !== "string" || !password) {
        return res.redirect("/acceptreq?msg=Doctor+not+found+or+password+missing!!");
      }
      const keyPair = await Keypair.findOne({ userId: doctor._id });
      if (!keyPair) {
        return res.redirect("/acceptreq?msg=This+doctor+has+not+generated+a+key+yet!!");
      }

      // Integrity gate: never share a file that changed (or vanished) since it was uploaded.
      const problems = [];
      for (const file of files) {
        const check = await verifyStoredFile(path.join(UPLOAD_DIR, file.fileName), file.fileHash);
        if (check.status === "tampered" || check.status === "missing") {
          problems.push(`${file.fileOriginalName || file.fileName} (${check.status})`);
        }
      }
      if (problems.length) {
        const warning = `Integrity check failed for: ${problems.join(", ")}. Nothing was shared.`;
        return res.redirect("/acceptreq?msg=" + encodeURIComponent(warning));
      }

      const zip = new Admzip();

      files.forEach((file) => {
        const fileOriginal = path.join(UPLOAD_DIR, file.fileName);
        const fileOriginalName = file.fileOriginalName || file.fileName;
        zip.addLocalFile(fileOriginal, null, fileOriginalName);
      });
      const currentDate = moment().format("YYYY-MM-DD_HH-mm-ss");
      const zipFileName = `${patient.name}_${currentDate}.zip`;
      const inputZip = path.join(UPLOAD_DIR, zipFileName);
      zip.writeZip(inputZip);

      const pZipName = `${patient.name}_${currentDate}P.zip`;
      const filename = await generateRandomFilename(pZipName);
      const outputZip = path.join(UPLOAD_DIR, filename);

      // Wait for the AES-encrypted zip to exist before recording it (previously the DB record
      // was saved and the response sent while Python was still running).
      try {
        await encryptZip(inputZip, outputZip, password);
      } catch (err) {
        console.error(err.message);
        fs.rmSync(inputZip, { force: true });
        fs.rmSync(outputZip, { force: true });
        return res
          .status(500)
          .send("Could not create the encrypted file. Check that Python 3 and pyzipper are installed (see README).");
      }
      const zipHash = await sha256File(outputZip);

      const uploadzip = new uploadFile({
        fileName: filename,
        fileOriginalName: pZipName,
        userId: doctor._id,
        fileHash: zipHash,
      });
      await uploadzip.save();

      const fileId = uploadzip._id;
      const encryptedPassword = encryptWithPublicKey(
        password,
        keyPair.publicKey
      );
      const requestUpdate = await Request.findOneAndUpdate(
        { doctorId: doctor._id, patientId: patientId },
        { status: "accepted", fileId: fileId, password: encryptedPassword }
      );
      return res.redirect("/acceptreq?msg=Request+accepted+successfully!!");
    }else{
      const passphrase = req.body.passphrase;
      const patient=await User.findOne({email:req.body.email});
      const patientId=patient._id;
      const keyPair = await Keypair.findOne({ userId: user._id });
      const request=await Request.findOne({doctorId:user._id,patientId:patientId});
      const requests = await Request.find({ doctorId: req.session.user });
      const patientIds = requests.map((request) => request.patientId);
      const file = await uploadFile.find({ userId: user._id });
      const patients = await User.find({
        _id: { $in: patientIds },
        isDoctor: false,
      });
      try {
        const decryptedPassword = decryptWithPrivateKeyAndPassphrase(request.password, keyPair.privateKey , passphrase);
        return res.render('dashboard', { msg: `Password is: ${decryptedPassword} ,This password is used to decrypt the File!!`,user,patients,requests });
      } catch (error) {
        return res.render('dashboard', { msg: `Wrong Passphrase!!`,user,patients,requests });
      }
    }
  } catch (error) {
    console.log(error);
    if (!res.headersSent) {
      return res.status(500).send("Something went wrong!!");
    }
  }
});

app.get("/logout", (req, res) => {
  if (req.session.user) {
    req.session.destroy(() => {
      return res.redirect("/login?msg=Logged+out+successfully!!");
    });
  } else {
    res.redirect("/login");
  }
});

//Routes End

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Server is running on port ${PORT}\nhttp://localhost:${PORT}/`);
  });
}
module.exports = app;

const sendOTP = async ({ _id, email }, res) => {
  try {
    const otp = generateOtp();
    const mailOptions = {
      from: process.env.EMAIL,
      to: email,
      subject: "Verify your email!",
      html: `<h4>OTP: ${otp}</h4>`,
    };
    transporter.sendMail(mailOptions, function (error, info) {
      if (error) {
        console.log(error);
      } else {
        console.log(`OTP email sent: ${info.response}`);
        const userOTP = new UserOTP({
          userId: _id,
          otp,
        });
        userOTP.save();
      }
    });
  } catch (error) {
    console.log(error);
  }
};

const sendVerifyEmail = async (user) => {
  try {
    const mailOptions = {
      from: process.env.EMAIL,
      to: user.email,
      subject: "Verify your email!",
      html: `<h4>Click <a href="http://localhost:3000/verify?token=${user.verifyToken}">here</a> to verify your email</h4>`,
    };
    transporter.sendMail(mailOptions, function (error, info) {
      if (error) {
        console.log(error);
      } else {
        console.log(`Email sent: ${info.response}`);
      }
    });
  } catch (error) {
    console.log(error);
  }
};

const sendDoctorEmail = async (user, tempPassword) => {
  try {
    const mailOptions = {
      from: process.env.EMAIL,
      to: user.email,
      subject: "Verify your email!",
      html: `<p>Hello ${user.name},<br><br>Change your password to activate and get verified!!<br>Link: http://localhost:3000/changepassword<br>Email: ${user.email}<br>Temporary password: ${tempPassword}<br></p>`,
    };
    transporter.sendMail(mailOptions, function (error, info) {
      if (error) {
        console.log(error);
      } else {
        console.log(`Email sent: ${info.response}`);
      }
    });
  } catch (error) {
    console.log(error);
  }
};

// Runs scripts/zip_encrypt.py. The password goes in an environment variable, not on the command line.
const encryptZip = (inputZip, outputZip, password) => {
  return new Promise((resolve, reject) => {
    const python = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
    const proc = spawn(python, [path.join(__dirname, "../scripts/zip_encrypt.py"), inputZip, outputZip], {
      env: { ...process.env, ZIP_PASSWORD: password },
    });
    let stderr = "";
    proc.stderr.on("data", (d) => (stderr += d));
    proc.on("error", reject); // e.g. the python executable was not found
    proc.on("close", (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`zip_encrypt.py exited with code ${code}: ${stderr.trim()}`));
      }
    });
  });
};

const generateRandomFilename = (previousFilename) => {
  return new Promise((resolve, reject) => {
    crypto.randomBytes(16, (err, buf) => {
      if (err) {
        reject(err);
      } else {
        const newFilename =
          buf.toString("hex") + path.extname(previousFilename);
        resolve(newFilename);
      }
    });
  });
};

function generatekeypair(passphrase) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: {
      type: "spki",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
      cipher: "aes-256-cbc",
      passphrase: passphrase,
    },
  });
  return { publicKey, privateKey };
}

function encryptWithPublicKey(data, publicKey) {
  const bufferData = Buffer.from(data, 'utf-8');
  const key = crypto.createPublicKey({ key: publicKey, format: 'pem', type: 'spki' });
  const encryptedBuffer = crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, bufferData);
  return encryptedBuffer.toString('base64');
}

function decryptWithPrivateKeyAndPassphrase(encryptedData, privateKey, passphrase) {
  const bufferEncryptedData = Buffer.from(encryptedData, 'base64');
  const key = crypto.createPrivateKey({ key: privateKey, format: 'pem', type: 'pkcs8', passphrase: passphrase });
  const decryptedBuffer = crypto.privateDecrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, bufferEncryptedData);
  return decryptedBuffer.toString('utf-8');
}