const express = require("express");
const multer = require("multer");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// Admin credentials (override via environment variables in production!)
const ADMIN_USER = process.env.ADMIN_USER || "raj";
const ADMIN_PASS = process.env.ADMIN_PASS || "RPFitness@2026";
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.createHash("sha256").update(ADMIN_PASS + "_rp_secret_key").digest("hex");

// Directories
const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");
const UPLOAD_DIR = path.join(__dirname, "uploads", "videos");
const BRANDING_DIR = path.join(__dirname, "uploads", "branding");
const PUBLIC_DIR = path.join(__dirname, "public");

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
fs.mkdirSync(BRANDING_DIR, { recursive: true });

function getInitialDatabase() {
  return {
    logoFile: null,
    programs: [
      {
        id: "personal-training",
        number: "01",
        tag: "Flagship 1-on-1",
        title: "ELITE PERSONAL TRAINING",
        description: "Maximum 1-on-1 focus for rapid results in Fat Loss, Muscle Gain, or Specialized Injury Care.",
        offlinePrice: 15000,
        onlinePrice: 12000,
        sessions: 26,
        featured: true
      },
      {
        id: "strength-conditioning",
        number: "02",
        tag: "Athletic Output",
        title: "HIGH-PERFORMANCE S&C",
        description: "Built specifically for competitive athletes and performance-driven clients looking to dominate.",
        offlinePrice: 12000,
        onlinePrice: 10000,
        sessions: 12,
        featured: false
      },
      {
        id: "cricket-sc",
        number: "03",
        tag: "Pro Cricketer Prep",
        title: "SPECIALIZED CRICKET S&C",
        description: "Professional-grade programming focusing on explosive speed, rotational power, and match-day agility.",
        offlinePrice: 12000,
        onlinePrice: 10000,
        sessions: 12,
        featured: false
      },
      {
        id: "rehab-prehab",
        number: "04",
        tag: "Recovery & Mobility",
        title: "INJURY REHAB & PREHAB",
        description: "Scientific movement correction, pain elimination, and structural joint strengthening.",
        offlinePrice: 12000,
        onlinePrice: 10000,
        sessions: 12,
        featured: false
      },
      {
        id: "olympic-weightlifting",
        number: "05",
        tag: "Explosive Technique",
        title: "OLYMPIC WEIGHTLIFTING",
        description: "Master elite power development through precise Snatch and Clean & Jerk technical mastery.",
        offlinePrice: 6000,
        onlinePrice: 5000,
        sessions: 12,
        featured: false
      },
      {
        id: "group-training",
        number: "06",
        tag: "High-Energy Community",
        title: "DYNAMIC GROUP TRAINING",
        description: "Achieve peak fitness and strength inside an intense, motivating, small-group community.",
        offlinePrice: 12000,
        onlinePrice: 10000,
        sessions: 12,
        featured: false
      }
    ],
    nutritionPlans: [
      {
        id: "nutri-1m",
        badge: "Starter Sprint",
        title: "1 MONTH INTENSIVE PLAN",
        price: 10000,
        note: "Fully personalised Veg / Non-Veg macro blueprint to kickstart fat loss or lean muscle growth.",
        bestValue: false
      },
      {
        id: "nutri-3m",
        badge: "Save ₹10,000",
        title: "3 MONTHS TRANSFORMATION BLUEPRINT",
        price: 20000,
        note: "Progressive metabolic & body recomposition nutrition across a full 12-week transformation cycle.",
        bestValue: false
      },
      {
        id: "nutri-6m",
        badge: "Save ₹30,000",
        title: "6 MONTHS COMPLETE LIFESTYLE OVERHAUL",
        price: 30000,
        note: "Complete physique & habit transformation with multi-phase fat loss, refeeds, and performance fueling.",
        bestValue: false
      },
      {
        id: "nutri-1y",
        badge: "👑 Best Value — Save ₹80,000!",
        title: "1 YEAR ELITE LEGACY MEMBERSHIP",
        price: 40000,
        note: "Year-round elite nutrition coaching covering cutting, lean bulking, maintenance & peak conditioning.",
        bestValue: true
      }
    ],
    consultations: [],
    reviews: []
  };
}

function readDB() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = getInitialDatabase();
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), "utf-8");
    return initial;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, "utf-8"));
  } catch (err) {
    console.error("Failed to read DB:", err);
    return getInitialDatabase();
  }
}

function writeDB(data) {
  const tmpFile = DB_FILE + ".tmp";
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), "utf-8");
  fs.renameSync(tmpFile, DB_FILE);
}

// Resolve logo URL from uploaded branding or public/logo.*
function resolveLogoUrl(db) {
  if (db.logoFile && fs.existsSync(path.join(BRANDING_DIR, db.logoFile))) {
    return `/uploads/branding/${db.logoFile}`;
  }
  for (const ext of [".png", ".jpg", ".jpeg", ".webp"]) {
    if (fs.existsSync(path.join(PUBLIC_DIR, `logo${ext}`))) {
      return `/logo${ext}`;
    }
  }
  return null;
}

readDB();

// Auth helpers
function createToken(username) {
  const payload = Buffer.from(
    JSON.stringify({ user: username, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  const expectedSig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf-8"));
    if (parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function requireAdmin(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  const user = verifyToken(token);
  if (!user) {
    return res.status(401).json({ error: "Unauthorized. Please log in again." });
  }
  req.admin = user;
  next();
}

function normalizeVideoUrl(rawUrl) {
  if (!rawUrl) return "";
  const url = rawUrl.trim();
  try {
    const parsed = new URL(url);
    if (parsed.hostname.includes("youtu.be")) {
      const id = parsed.pathname.replace("/", "");
      return id ? `https://www.youtube.com/embed/${id}` : url;
    }
    if (parsed.hostname.includes("youtube.com")) {
      if (parsed.pathname.startsWith("/shorts/")) {
        const id = parsed.pathname.split("/shorts/")[1].split("/")[0];
        return id ? `https://www.youtube.com/embed/${id}` : url;
      }
      if (parsed.pathname.startsWith("/embed/")) return url;
      const id = parsed.searchParams.get("v");
      return id ? `https://www.youtube.com/embed/${id}` : url;
    }
  } catch {
    return url;
  }
  return url;
}

// Multer for Videos
const ALLOWED_VIDEO_EXTS = new Set([".mp4", ".webm", ".mov", ".m4v"]);
const uploadVideo = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      const safeExt = ALLOWED_VIDEO_EXTS.has(ext) ? ext : ".mp4";
      cb(null, `rp-review-${Date.now()}-${crypto.randomBytes(4).toString("hex")}${safeExt}`);
    }
  }),
  limits: { fileSize: 150 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ALLOWED_VIDEO_EXTS.has(ext) || file.mimetype.startsWith("video/")) cb(null, true);
    else cb(new Error("Only .mp4, .webm, .mov, or .m4v video files are allowed."));
  }
});

// Multer for Logo Image
const ALLOWED_IMG_EXTS = new Set([".png", ".jpg", ".jpeg", ".webp"]);
const uploadLogo = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, BRANDING_DIR),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      const safeExt = ALLOWED_IMG_EXTS.has(ext) ? ext : ".png";
      cb(null, `rp-logo-${Date.now()}${safeExt}`);
    }
  }),
  limits: { fileSize: 10 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (ALLOWED_IMG_EXTS.has(ext) || file.mimetype.startsWith("image/")) cb(null, true);
    else cb(new Error("Only .png, .jpg, .jpeg, or .webp image files are allowed."));
  }
});

// Middleware
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use("/uploads/videos", express.static(UPLOAD_DIR));
app.use("/uploads/branding", express.static(BRANDING_DIR));
app.use(express.static(PUBLIC_DIR));

// ==================== PUBLIC ROUTES ====================

app.get("/api/site-data", (_req, res) => {
  const db = readDB();
  const approvedReviews = db.reviews
    .filter((r) => r.approved)
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));

  res.json({
    logoUrl: resolveLogoUrl(db),
    programs: db.programs,
    nutritionPlans: db.nutritionPlans,
    reviews: approvedReviews
  });
});

app.post("/api/consultations", (req, res) => {
  const { name, phone, email, goal, program, mode, dietPreference, message } = req.body || {};
  if (!name || !name.trim() || !phone || !phone.trim()) {
    return res.status(400).json({ error: "Full Name and Phone / WhatsApp number are required." });
  }

  const db = readDB();
  const newLead = {
    id: "lead_" + Date.now() + "_" + crypto.randomBytes(3).toString("hex"),
    name: String(name).trim().slice(0, 120),
    phone: String(phone).trim().slice(0, 40),
    email: String(email || "").trim().slice(0, 120),
    goal: String(goal || "General Transformation").trim().slice(0, 120),
    program: String(program || "Not decided yet").trim().slice(0, 120),
    mode: String(mode || "Online (Global)").trim().slice(0, 60),
    dietPreference: String(dietPreference || "Flexible").trim().slice(0, 60),
    message: String(message || "").trim().slice(0, 1000),
    status: "New",
    coachNotes: "",
    createdAt: new Date().toISOString()
  };

  db.consultations.unshift(newLead);
  writeDB(db);
  res.status(201).json({
    success: true,
    message: "Your consultation request has been received! Coach Raj Pandey will contact you shortly.",
    leadId: newLead.id
  });
});

app.post("/api/reviews/submit", uploadVideo.single("video"), (req, res) => {
  const { clientName, category, programUsed, rating, quote, externalUrl } = req.body || {};
  if (!clientName || !clientName.trim() || !quote || !quote.trim()) {
    if (req.file) fs.unlink(req.file.path, () => {});
    return res.status(400).json({ error: "Your name and transformation review quote are required." });
  }

  let videoUrl = "";
  let videoType = "none";
  if (req.file) {
    videoUrl = `/uploads/videos/${req.file.filename}`;
    videoType = "file";
  } else if (externalUrl && externalUrl.trim()) {
    videoUrl = normalizeVideoUrl(externalUrl);
    videoType = videoUrl.includes("youtube.com/embed") ? "youtube" : "file";
  } else {
    return res.status(400).json({ error: "Please upload a video file or provide a YouTube video link." });
  }

  const db = readDB();
  const review = {
    id: "rev_" + Date.now() + "_" + crypto.randomBytes(3).toString("hex"),
    clientName: String(clientName).trim().slice(0, 100),
    category: ["fatloss", "cricket", "rehab"].includes(category) ? category : "fatloss",
    programUsed: String(programUsed || "RP Fitness Coaching").trim().slice(0, 120),
    rating: Math.min(5, Math.max(1, Number(rating) || 5)),
    quote: String(quote).trim().slice(0, 500),
    videoUrl,
    videoType,
    filename: req.file ? req.file.filename : null,
    approved: false,
    createdAt: new Date().toISOString()
  };

  db.reviews.unshift(review);
  writeDB(db);
  res.status(201).json({
    success: true,
    message: "Thank you! Your video review was uploaded and will go live once Coach Raj approves it."
  });
});

// ==================== AUTH & ADMIN ROUTES ====================

app.post("/api/auth/login", (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    return res.json({ success: true, token: createToken(username), username });
  }
  res.status(401).json({ error: "Invalid username or password." });
});

app.get("/api/auth/verify", requireAdmin, (req, res) => {
  res.json({ valid: true, user: req.admin.user });
});

app.get("/api/admin/dashboard", requireAdmin, (_req, res) => {
  const db = readDB();
  res.json({
    logoUrl: resolveLogoUrl(db),
    consultations: db.consultations,
    reviews: db.reviews,
    programs: db.programs,
    nutritionPlans: db.nutritionPlans
  });
});

// Upload / Update Website Logo
app.post("/api/admin/logo", requireAdmin, uploadLogo.single("logo"), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "Please select an image file (.png, .jpg, .jpeg, .webp)." });
  }
  const db = readDB();
  if (db.logoFile) {
    const oldPath = path.join(BRANDING_DIR, db.logoFile);
    if (fs.existsSync(oldPath)) fs.unlink(oldPath, () => {});
  }
  db.logoFile = req.file.filename;
  writeDB(db);

  res.json({
    success: true,
    logoUrl: `/uploads/branding/${req.file.filename}`
  });
});

app.patch("/api/admin/consultations/:id", requireAdmin, (req, res) => {
  const db = readDB();
  const lead = db.consultations.find((c) => c.id === req.params.id);
  if (!lead) return res.status(404).json({ error: "Inquiry not found." });

  if (req.body.status) lead.status = String(req.body.status).slice(0, 40);
  if (typeof req.body.coachNotes === "string") lead.coachNotes = req.body.coachNotes.slice(0, 1000);
  writeDB(db);
  res.json({ success: true, lead });
});

app.delete("/api/admin/consultations/:id", requireAdmin, (req, res) => {
  const db = readDB();
  db.consultations = db.consultations.filter((c) => c.id !== req.params.id);
  writeDB(db);
  res.json({ success: true });
});

app.post("/api/admin/reviews/upload", requireAdmin, uploadVideo.single("video"), (req, res) => {
  const { clientName, category, programUsed, rating, quote, externalUrl } = req.body || {};
  if (!clientName || !clientName.trim() || !quote || !quote.trim()) {
    if (req.file) fs.unlink(req.file.path, () => {});
    return res.status(400).json({ error: "Client Name and Review Quote are required." });
  }

  let videoUrl = "";
  let videoType = "none";
  if (req.file) {
    videoUrl = `/uploads/videos/${req.file.filename}`;
    videoType = "file";
  } else if (externalUrl && externalUrl.trim()) {
    videoUrl = normalizeVideoUrl(externalUrl);
    videoType = videoUrl.includes("youtube.com/embed") ? "youtube" : "file";
  } else {
    return res.status(400).json({ error: "Please attach a video file or enter a YouTube/MP4 URL." });
  }

  const db = readDB();
  const review = {
    id: "rev_" + Date.now() + "_" + crypto.randomBytes(3).toString("hex"),
    clientName: String(clientName).trim().slice(0, 100),
    category: ["fatloss", "cricket", "rehab"].includes(category) ? category : "fatloss",
    programUsed: String(programUsed || "RP Fitness Coaching").trim().slice(0, 120),
    rating: Math.min(5, Math.max(1, Number(rating) || 5)),
    quote: String(quote).trim().slice(0, 500),
    videoUrl,
    videoType,
    filename: req.file ? req.file.filename : null,
    approved: true,
    createdAt: new Date().toISOString()
  };

  db.reviews.unshift(review);
  writeDB(db);
  res.status(201).json({ success: true, review });
});

app.patch("/api/admin/reviews/:id", requireAdmin, (req, res) => {
  const db = readDB();
  const rev = db.reviews.find((r) => r.id === req.params.id);
  if (!rev) return res.status(404).json({ error: "Review not found." });

  if (typeof req.body.approved === "boolean") rev.approved = req.body.approved;
  if (req.body.clientName) rev.clientName = String(req.body.clientName).trim().slice(0, 100);
  if (req.body.quote) rev.quote = String(req.body.quote).trim().slice(0, 500);
  writeDB(db);
  res.json({ success: true, review: rev });
});

app.delete("/api/admin/reviews/:id", requireAdmin, (req, res) => {
  const db = readDB();
  const rev = db.reviews.find((r) => r.id === req.params.id);
  if (rev && rev.filename) {
    const filePath = path.join(UPLOAD_DIR, rev.filename);
    if (fs.existsSync(filePath)) fs.unlink(filePath, () => {});
  }
  db.reviews = db.reviews.filter((r) => r.id !== req.params.id);
  writeDB(db);
  res.json({ success: true });
});

app.put("/api/admin/programs/:id", requireAdmin, (req, res) => {
  const db = readDB();
  const prog = db.programs.find((p) => p.id === req.params.id);
  if (!prog) return res.status(404).json({ error: "Program not found." });

  if (req.body.offlinePrice !== undefined) prog.offlinePrice = Number(req.body.offlinePrice);
  if (req.body.onlinePrice !== undefined) prog.onlinePrice = Number(req.body.onlinePrice);
  if (req.body.sessions !== undefined) prog.sessions = Number(req.body.sessions);
  writeDB(db);
  res.json({ success: true, program: prog });
});

app.put("/api/admin/nutrition/:id", requireAdmin, (req, res) => {
  const db = readDB();
  const plan = db.nutritionPlans.find((n) => n.id === req.params.id);
  if (!plan) return res.status(404).json({ error: "Nutrition plan not found." });

  if (req.body.price !== undefined) plan.price = Number(req.body.price);
  if (req.body.badge) plan.badge = String(req.body.badge).slice(0, 80);
  writeDB(db);
  res.json({ success: true, plan });
});

app.get("/admin", (_req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "admin.html"));
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(err.status || 400).json({ error: err.message || "Unexpected server error." });
});

app.listen(PORT, () => {
  console.log(`\n🔥 RP Fitness Full-Stack Server running at: http://localhost:${PORT}`);
  console.log(`🔐 Coach Admin Portal available at:        http://localhost:${PORT}/admin`);
  console.log(`👤 Default Admin Login -> User: ${ADMIN_USER} | Pass: ${ADMIN_PASS}\n`);
});