require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "academy.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','member')),
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS assessments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 person_name TEXT NOT NULL,
 person_id TEXT NOT NULL,
 result TEXT NOT NULL CHECK(result IN ('passed','failed')),
 notes TEXT NOT NULL DEFAULT '',
 answers_json TEXT NOT NULL,
 created_by INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS protocol_assessments (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 person_name TEXT NOT NULL,
 person_id TEXT NOT NULL,
 result TEXT NOT NULL CHECK(result IN ('passed','failed')),
 notes TEXT NOT NULL DEFAULT '',
 answers_json TEXT NOT NULL,
 created_by INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
`);

const QUESTIONS = [
{ question: 'ما عدد الوحدات في البقالة؟', guide: 'الإجابة المقبولة: 4 أو 2 وحدات، وفق نظام الحالة المعتمد في المدينة. تُقبل الإجابة التي تطابق أحد العددين المعتمدين.' },
{ question: 'ما عدد الوحدات في سرقة بنك فليكا؟', guide: 'الإجابة المقبولة: 8 أو 4 وحدات، وفق نظام الحالة المعتمد في المدينة. تُقبل الإجابة التي تطابق أحد العددين المعتمدين.' },
{ question: 'ما عدد الوحدات في سرقة المنزل؟', guide: 'الإجابة المقبولة: 4 أو 1 وحدة، وفق نظام الحالة المعتمد في المدينة. تُقبل الإجابة التي تطابق أحد العددين المعتمدين.' },
{ question: 'اذكر قانونين من قوانين النطح المعتمدة في السيرفر.', guide: 'يُقبل أي قانونين صحيحين من لائحة السيرفر المعتمدة. لا يشترط تطابق الصياغة حرفياً؛ المهم صحة المعنى.' },
{ question: 'اذكر قانونين من قوانين التيزر المعتمدة في السيرفر.', guide: 'يُقبل أي قانونين صحيحين من لائحة السيرفر المعتمدة. لا يشترط تطابق الصياغة حرفياً؛ المهم صحة المعنى.' },
{ question: 'ما معنى مسؤول الفترة؟', guide: 'الشخص الأعلى رتبة في الميدان أو من يعيّنه الأعلى رتبة، ويتابع جاهزية الدسباتش ويتولى مسؤولية تنظيم الميدان.' },
{ question: 'ما معنى مسؤول الحالة؟', guide: 'الشخص المسؤول عن إدارة الحالة من بدايتها إلى نهايتها، وتنسيق الإجراءات واتخاذ القرارات المتعلقة بها وفق صلاحياته.' },
{ question: 'اذكر 3 من الأمور التي يجب على مسؤول الحالة فعلها.', guide: 'تُقبل أي ثلاثة واجبات صحيحة من مهام مسؤول الحالة الواردة في دليل الأكاديمية، مثل تنظيم الأدوار والتنسيق والرهائن والوحدات والدسباتش.' },
{ question: 'اذكر 6 من مهام الدسباتش.', guide: 'تُقبل أي ست مهام صحيحة من مهام الدسباتش المعتمدة، مثل تنظيم البلاغات، توجيه الوحدات، متابعة الأعداد، التنسيق، توزيع الوحدات، ومتابعة جاهزيتها.' },
{ question: 'ما هي مسميات الرتب جميعها؟', guide: 'تُقيّم الإجابة بحسب تقسيم الرتب وألقاب المخاطبة المعتمد في السؤال الرسمي. تُقبل الصياغة المكافئة إذا حافظت على نطاقات الرتب والألقاب الصحيحة.' },
{ question: 'ما الذي يجب عليك فعله في الاستيقاف المروري؟ اذكر 3 أمور.', guide: 'تُقبل أي ثلاثة إجراءات صحيحة من بروتوكول الاستيقاف المعتمد في السيرفر، مع مراعاة السلامة والتواصل المهني والإبلاغ وفق تعليمات المدينة.' },
{ question: 'اذكر ما لا يقل عن 3 واجبات صحيحة لمسؤول الفترة أو الدسباتش عند تنظيم الميدان.', guide: 'تُقبل الإجابات المطابقة للمهام التنظيمية الواردة في دليل الأكاديمية، ويُقيّم المعنى لا التطابق الحرفي.' }
];

const PROTOCOL_QUESTIONS = [
  {
    "question": "ما معنى الرمز 10-0؟",
    "guide": "الإجابة الصحيحة: الشرطي بحاجة لمسعف. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "الشرطي بحاجة لمسعف",
    "code": "10-0",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-1؟",
    "guide": "الإجابة الصحيحة: مطاردة مركبة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "مطاردة مركبة",
    "code": "10-1",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-2؟",
    "guide": "الإجابة الصحيحة: غير صحيح. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "غير صحيح",
    "code": "10-2",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-3؟",
    "guide": "الإجابة الصحيحة: استيقاف مروري. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "استيقاف مروري",
    "code": "10-3",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-4؟",
    "guide": "الإجابة الصحيحة: علم. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "علم",
    "code": "10-4",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-5؟",
    "guide": "الإجابة الصحيحة: سرقة سيارة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "سرقة سيارة",
    "code": "10-5",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-6؟",
    "guide": "الإجابة الصحيحة: سرقة منزل. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "سرقة منزل",
    "code": "10-6",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز 10-7؟",
    "guide": "الإجابة الصحيحة: سرقة بقالة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "سرقة بقالة",
    "code": "10-7",
    "group": "رموز 10"
  },
  {
    "question": "ما معنى الرمز زيرو-ون؟",
    "guide": "الإجابة الصحيحة: غفوة أو استراحة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "غفوة أو استراحة",
    "code": "زيرو-ون",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-تو؟",
    "guide": "الإجابة الصحيحة: الإشارة واضحة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "الإشارة واضحة",
    "code": "زيرو-تو",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-ثري؟",
    "guide": "الإجابة الصحيحة: التأكد من إشارة الراديو. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "التأكد من إشارة الراديو",
    "code": "زيرو-ثري",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-فور؟",
    "guide": "الإجابة الصحيحة: إلغاء الإبلاغ. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "إلغاء الإبلاغ",
    "code": "زيرو-فور",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-فايف؟",
    "guide": "الإجابة الصحيحة: عسكري مشغول. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "عسكري مشغول",
    "code": "زيرو-فايف",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-سكس؟",
    "guide": "الإجابة الصحيحة: كرر الإبلاغ. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "كرر الإبلاغ",
    "code": "زيرو-سكس",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-سفن؟",
    "guide": "الإجابة الصحيحة: تسجيل خروج. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "تسجيل خروج",
    "code": "زيرو-سفن",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-ايت؟",
    "guide": "الإجابة الصحيحة: تسجيل دخول. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "تسجيل دخول",
    "code": "زيرو-ايت",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز زيرو-ناين؟",
    "guide": "الإجابة الصحيحة: اصطفاف عسكري. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "اصطفاف عسكري",
    "code": "زيرو-ناين",
    "group": "رموز زيرو"
  },
  {
    "question": "ما معنى الرمز كود-زيرو؟",
    "guide": "الإجابة الصحيحة: استنفار أمني. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "استنفار أمني",
    "code": "كود-زيرو",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-ون؟",
    "guide": "الإجابة الصحيحة: السيفتي مغلق. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "السيفتي مغلق",
    "code": "كود-ون",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-تو؟",
    "guide": "الإجابة الصحيحة: سيفتي بدون صوت. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "سيفتي بدون صوت",
    "code": "كود-تو",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-ثري؟",
    "guide": "الإجابة الصحيحة: سيفتي مع صوت. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "سيفتي مع صوت",
    "code": "كود-ثري",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-فور؟",
    "guide": "الإجابة الصحيحة: موقع آمن. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "موقع آمن",
    "code": "كود-فور",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-سكس؟",
    "guide": "الإجابة الصحيحة: جاري التحقق من المكان أو الحالة وتفتيش المنطقة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "جاري التحقق من المكان أو الحالة وتفتيش المنطقة",
    "code": "كود-سكس",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-سفن؟",
    "guide": "الإجابة الصحيحة: سحراء فلاش. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "سحراء فلاش",
    "code": "كود-سفن",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-ايت؟",
    "guide": "الإجابة الصحيحة: مسح البصمات. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "مسح البصمات",
    "code": "كود-ايت",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-ناين؟",
    "guide": "الإجابة الصحيحة: انتهت الحالة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "انتهت الحالة",
    "code": "كود-ناين",
    "group": "طريقة النطق"
  },
  {
    "question": "ما معنى الرمز كود-تن؟",
    "guide": "الإجابة الصحيحة: وصلت للحالة. يُقبل اختلاف الصياغة إذا حافظ على المعنى.",
    "expected": "وصلت للحالة",
    "code": "كود-تن",
    "group": "طريقة النطق"
  }
];

function seedAdmin() {
  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;
  if (!username || !password) {
    console.warn("ADMIN_USERNAME / ADMIN_PASSWORD not set. Create an admin before using the portal.");
    return;
  }
  const existing = db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if (!existing) {
    const hash = bcrypt.hashSync(password, 12);
    db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'admin')").run(username, hash);
    console.log("Initial administrator created from environment settings.");
  }
}
seedAdmin();

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"],
    styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
    fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
    scriptSrc: ["'self'"],
    imgSrc: ["'self'", "data:"],
    connectSrc: ["'self'"]
  }
}}));
app.use(express.json({limit:"40kb"}));
app.use(express.urlencoded({extended:false,limit:"20kb"}));
app.set("trust proxy", 1);
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR, concurrentDB: true }),
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret-before-deployment",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly:true, sameSite:"strict", secure: process.env.NODE_ENV === "production", maxAge: 8*60*60*1000 }
}));

const loginLimiter = rateLimit({windowMs:15*60*1000, limit:10, standardHeaders:true, legacyHeaders:false,
  message:{error:"محاولات كثيرة. حاول مرة أخرى بعد قليل."}});
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"يلزم تسجيل الدخول."});
const requireAdmin = (req,res,next) => req.session.user?.role === "admin" ? next() : res.status(403).json({error:"هذه الصلاحية للإدارة فقط."});
const csrf = (req,res,next) => {
  if (req.path === "/login" && req.method === "POST") return next();

  if (["POST","PUT","PATCH","DELETE"].includes(req.method)) {
    const token = req.get("x-csrf-token");
    if (!req.session.csrfToken || token !== req.session.csrfToken) {
      return res.status(403).json({error:"انتهت صلاحية الجلسة. حدّث الصفحة وسجّل الدخول مجدداً."});
    }
  }
  next();
};
app.use("/api", csrf);

app.post("/api/login", loginLimiter, (req,res) => {
  const {username,password} = req.body || {};
  if (typeof username !== "string" || typeof password !== "string" || username.length>40 || password.length>200)
    return res.status(400).json({error:"أدخل اسم المستخدم وكلمة المرور."});
  const user = db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(username.trim());
  if (!user || !bcrypt.compareSync(password,user.password_hash)) return res.status(401).json({error:"بيانات الدخول غير صحيحة."});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:"تعذر بدء الجلسة."});
    req.session.user = {id:user.id, username:user.username, role:user.role};
    req.session.csrfToken = require("crypto").randomBytes(32).toString("hex");
    req.session.save(() => res.json({user:req.session.user, csrfToken:req.session.csrfToken}));
  });
});
app.post("/api/logout", requireAuth, (req,res) => req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me", requireAuth, (req,res) => res.json({user:req.session.user,csrfToken:req.session.csrfToken}));
app.get("/api/questions", requireAuth, (req,res) => res.json({questions:QUESTIONS}));
app.get("/api/protocols", requireAuth, (req,res) => res.json({questions:PROTOCOL_QUESTIONS}));

app.post("/api/assessments", requireAuth, (req,res) => {
  const {personName,personId,result,notes,answers} = req.body || {};
  if (typeof personName!=="string" || !personName.trim() || personName.length>100 ||
      typeof personId!=="string" || !personId.trim() || personId.length>40 ||
      !["passed","failed"].includes(result) || !Array.isArray(answers) || answers.length!==QUESTIONS.length ||
      typeof notes!=="string" || notes.length>1500)
    return res.status(400).json({error:"تحقق من البيانات المطلوبة."});
  const clean = answers.map((a,i) => {
    if (!a || a.status!=="answered" && a.status!=="unanswered" || typeof a.answer!=="string" || a.answer.length>1500 || ![0,0.5,1].includes(Number(a.score)))
      throw new Error("إجابة غير صالحة.");
    return {question:QUESTIONS[i].question,status:a.status,answer:a.answer.trim(),score:Number(a.score)};
  });
  try {
    const info = db.prepare(`INSERT INTO assessments(person_name,person_id,result,notes,answers_json,created_by)
      VALUES(?,?,?,?,?,?)`).run(personName.trim(),personId.trim(),result,notes.trim(),JSON.stringify(clean),req.session.user.id);
    res.json({ok:true,id:info.lastInsertRowid});
  } catch(e) { res.status(400).json({error:e.message==="إجابة غير صالحة."?e.message:"تعذر حفظ التقييم."}); }
});

app.get("/api/assessments", requireAuth, (req,res) => {
  const rows = req.session.user.role==="admin"
    ? db.prepare(`SELECT a.*,u.username AS evaluator FROM assessments a JOIN users u ON u.id=a.created_by ORDER BY a.id DESC`).all()
    : db.prepare(`SELECT a.*,u.username AS evaluator FROM assessments a JOIN users u ON u.id=a.created_by WHERE a.created_by=? ORDER BY a.id DESC`).all(req.session.user.id);
  res.json({assessments:rows.map(r=>({...r,answers:JSON.parse(r.answers_json)}))});
});

app.post("/api/protocol-assessments", requireAuth, (req,res) => {
  const {personName,personId,result,notes,answers} = req.body || {};
  if (typeof personName!=="string" || !personName.trim() || personName.length>100 ||
      typeof personId!=="string" || !personId.trim() || personId.length>40 ||
      !["passed","failed"].includes(result) || !Array.isArray(answers) || answers.length!==PROTOCOL_QUESTIONS.length ||
      typeof notes!=="string" || notes.length>1500)
    return res.status(400).json({error:"تحقق من البيانات المطلوبة."});
  const clean = answers.map((a,i) => {
    if (!a || !["answered","unanswered"].includes(a.status) || typeof a.answer!=="string" || a.answer.length>1500 || ![0,0.5,1].includes(Number(a.score)))
      throw new Error("إجابة غير صالحة.");
    return {question:PROTOCOL_QUESTIONS[i].question,expected:PROTOCOL_QUESTIONS[i].expected,code:PROTOCOL_QUESTIONS[i].code,status:a.status,answer:a.answer.trim(),score:Number(a.score)};
  });
  try {
    const info=db.prepare(`INSERT INTO protocol_assessments(person_name,person_id,result,notes,answers_json,created_by)
      VALUES(?,?,?,?,?,?)`).run(personName.trim(),personId.trim(),result,notes.trim(),JSON.stringify(clean),req.session.user.id);
    res.json({ok:true,id:info.lastInsertRowid});
  } catch(e) { res.status(400).json({error:"تعذر حفظ تقييم البروتوكولات."}); }
});
app.get("/api/protocol-assessments", requireAuth, (req,res) => {
  const rows=req.session.user.role==="admin"
    ? db.prepare(`SELECT a.*,u.username AS evaluator FROM protocol_assessments a JOIN users u ON u.id=a.created_by ORDER BY a.id DESC`).all()
    : db.prepare(`SELECT a.*,u.username AS evaluator FROM protocol_assessments a JOIN users u ON u.id=a.created_by WHERE a.created_by=? ORDER BY a.id DESC`).all(req.session.user.id);
  res.json({assessments:rows.map(r=>({...r,answers:JSON.parse(r.answers_json)}))});
});

app.post("/api/admin/users", requireAuth, requireAdmin, (req,res) => {
  const {username,password,role} = req.body || {};
  if (typeof username!=="string" || !/^[a-zA-Z0-9_.-]{3,30}$/.test(username) ||
      typeof password!=="string" || password.length<10 || password.length>100 ||
      !["admin","member"].includes(role))
    return res.status(400).json({error:"اسم المستخدم 3–30 حرفاً، وكلمة المرور 10 أحرف على الأقل."});
  try {
    const hash=bcrypt.hashSync(password,12);
    const info=db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)").run(username,hash,role);
    res.json({ok:true,id:info.lastInsertRowid});
  } catch(e) { res.status(409).json({error:"اسم المستخدم مستخدم مسبقاً."}); }
});
app.get("/api/admin/users", requireAuth, requireAdmin, (req,res) => {
  res.json({users:db.prepare("SELECT id,username,role,active,created_at FROM users ORDER BY id").all()});
});
app.patch("/api/admin/users/:id", requireAuth, requireAdmin, (req,res) => {
  const id=Number(req.params.id);
  if (!Number.isInteger(id) || id===req.session.user.id) return res.status(400).json({error:"لا يمكن تعديل هذا الحساب."});
  const {active}=req.body||{};
  if (![0,1].includes(active)) return res.status(400).json({error:"قيمة غير صحيحة."});
  const info=db.prepare("UPDATE users SET active=? WHERE id=?").run(active,id);
  if (!info.changes) return res.status(404).json({error:"الحساب غير موجود."});
  res.json({ok:true});
});

app.use(express.static(path.join(__dirname,"public")));
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Police Academy portal running on port ${PORT}`));
