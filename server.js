// server.js
const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const jwt = require("jsonwebtoken");
const multer = require("multer");
const cors = require("cors");
const Stripe = require("stripe");
const fs = require("fs");
const path = require("path");

const app = express();
const dbFile = "./school.db";
const upload = multer({ dest: "uploads/" });
const stripe = Stripe(process.env.STRIPE_SECRET || "sk_test_dummy");
const JWT_SECRET = process.env.JWT_SECRET || "changeme";
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

// ---------- DATABASE ----------
const dbExists = fs.existsSync(dbFile);
const db = new sqlite3.Database(dbFile);

if (!dbExists) {
  db.serialize(() => {
    db.run(`
      CREATE TABLE schools (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        api_key TEXT
      )
    `);
    db.run(`
      CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        school_id INTEGER,
        email TEXT UNIQUE,
        password TEXT,
        role TEXT CHECK(role IN ('admin','teacher','parent','student')),
        parent_email TEXT,
        consent_token TEXT,
        consent_confirmed INTEGER DEFAULT 0,
        FOREIGN KEY(school_id) REFERENCES schools(id)
      )
    `);
    db.run(`
      CREATE TABLE posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        school_id INTEGER,
        user_id INTEGER,
        title TEXT,
        content TEXT,
        attachment TEXT,
        paid INTEGER DEFAULT 0,
        price_cents INTEGER DEFAULT 0,
        FOREIGN KEY(school_id) REFERENCES schools(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
      )
    `);
    db.run(`
      CREATE TABLE purchases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        post_id INTEGER,
        stripe_id TEXT,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(post_id) REFERENCES posts(id)
      )
    `);
    db.run("INSERT INTO schools (name, api_key) VALUES (?, ?)", ["Demo School", "DEMO_API_KEY_123"]);
    db.run(
      "INSERT INTO users (school_id, email, password, role, consent_confirmed) VALUES (1, 'admin@demo.school', 'admin123', 'admin', 1)"
    );
    console.log("Database initialized with Demo School (API key: DEMO_API_KEY_123)");
  });
}

// ---------- AUTH ----------
function auth(req, res, next) {
  const header = req.headers["authorization"];
  if (!header) return res.status(401).send("No token");
  try {
    const token = header.split(" ")[1];
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).send("Invalid token");
  }
}

app.post("/api/login", (req, res) => {
  const { email, password, apiKey } = req.body;
  db.get("SELECT * FROM schools WHERE api_key = ?", [apiKey], (err, school) => {
    if (!school) return res.status(401).send("Invalid school API key");
    db.get("SELECT * FROM users WHERE email = ? AND school_id = ?", [email, school.id], (err, user) => {
      if (!user) return res.status(401).send("User not found");
      if (user.password !== password) return res.status(401).send("Wrong password");
      if (user.role === "student" && !user.consent_confirmed) return res.status(403).send("Parental consent required");
      const token = jwt.sign({ id: user.id, role: user.role, school_id: user.school_id }, JWT_SECRET);
      res.json({ token, role: user.role });
    });
  });
});

// ---------- POSTS ----------
app.get("/api/posts", auth, (req, res) => {
  db.all("SELECT * FROM posts WHERE school_id = ?", [req.user.school_id], (err, rows) => res.json(rows));
});

app.post("/api/posts", auth, upload.single("attachment"), (req, res) => {
  if (!["teacher", "admin"].includes(req.user.role)) return res.status(403).send("Forbidden");
  const { title, content, paid, price_cents } = req.body;
  db.run(
    "INSERT INTO posts (school_id, user_id, title, content, attachment, paid, price_cents) VALUES (?,?,?,?,?,?,?)",
    [req.user.school_id, req.user.id, title, content, req.file?.path, paid ? 1 : 0, price_cents || 0],
    function () {
      res.json({ id: this.lastID });
    }
  );
});

// ---------- STRIPE PURCHASE ----------
app.post("/api/create-checkout-session", auth, async (req, res) => {
  const { post_id } = req.body;
  db.get("SELECT * FROM posts WHERE id = ? AND school_id = ?", [post_id, req.user.school_id], async (err, post) => {
    if (!post || !post.paid) return res.status(400).send("Not purchasable");
    const session = await stripe.checkout.sessions.create({
      payment_method_types: ["card"],
      line_items: [
        {
          price_data: {
            currency: "usd",
            product_data: { name: post.title },
            unit_amount: post.price_cents,
          },
          quantity: 1,
        },
      ],
      mode: "payment",
      success_url: "http://localhost:5173/?success",
      cancel_url: "http://localhost:5173/?cancel",
    });
    res.json({ url: session.url });
  });
});

app.listen(PORT, () => console.log(`Backend running on http://localhost:${PORT}`));
