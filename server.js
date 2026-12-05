require("dotenv").config();

const express = require("express");
const cookieSession = require("cookie-session");
const bcrypt = require("bcryptjs");
const { createClient } = require("@libsql/client");
const path = require("path");

const app = express();
app.set("trust proxy", 1);
const PORT = process.env.PORT || 3000;

if (!process.env.TURSO_DATABASE_URL || !process.env.TURSO_AUTH_TOKEN) {
  console.warn("⚠️ Missing TURSO_DATABASE_URL or TURSO_AUTH_TOKEN.");
}

const db = createClient({
  url: process.env.TURSO_DATABASE_URL || "file:local.db",
  authToken: process.env.TURSO_AUTH_TOKEN
});

app.use(cookieSession({
  name: "agendaos_session",
  keys: [process.env.SESSION_SECRET],
  httpOnly: true,
  sameSite: "lax",
  secure: process.env.NODE_ENV === "production",
  maxAge: 7 * 24 * 60 * 60 * 1000
}));

app.use(express.static(path.join(__dirname, "public")));

async function initializeDatabase() {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await db.execute(`
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      start_at TEXT NOT NULL,
      end_at TEXT NOT NULL,
      color TEXT NOT NULL DEFAULT '#4f8cff',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
  `);

  await db.execute("CREATE INDEX IF NOT EXISTS events_user_start_idx ON events(user_id, start_at)");
}

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: "Please sign in to continue." });
  }
  next();
}

function validEvent(body) {
  const { title, description = "", startAt, endAt, color = "#4f8cff" } = body || {};
  if (typeof title !== "string" || !title.trim() || title.trim().length > 100) return false;
  if (typeof description !== "string" || description.length > 1000) return false;
  if (!startAt || !endAt || Number.isNaN(Date.parse(startAt)) || Number.isNaN(Date.parse(endAt))) return false;
  if (Date.parse(endAt) <= Date.parse(startAt)) return false;
  if (typeof color !== "string" || !/^#[0-9a-fA-F]{6}$/.test(color)) return false;
  return true;
}

app.post("/api/auth/register", async (req, res) => {
  try {
    const body = req.body || {};
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    // Keep the rest of your registration code here
    const password = String(req.body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({ error: "Password must be between 8 and 72 characters." });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const result = await db.execute({
      sql: "INSERT INTO users (email, password_hash) VALUES (?, ?)",
      args: [email, passwordHash]
    });

    req.session.userId = Number(result.lastInsertRowid);
    req.session.email = email;
    res.status(201).json({ user: { id: req.session.userId, email } });
  } catch (error) {
    if (String(error.message).toLowerCase().includes("unique")) {
      return res.status(409).json({ error: "An account with that email already exists." });
    }
  console.error("Registration error:", error);

res.status(500).json({
  error: "Could not create your account.",
  details: error.message
});
  }
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const body = req.body || {};
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!email || !email.includes("@")) {
      return res.status(400).json({ error: "Invalid email." });
    }

    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({
        error: "Password must be between 8 and 72 characters."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await db.execute({
      sql: "INSERT INTO users (email, password_hash) VALUES (?, ?)",
      args: [email, passwordHash]
    });

    req.session.userId = Number(result.lastInsertRowid);
    req.session.email = email;

    res.status(201).json({
      user: { id: req.session.userId, email }
    });

  } catch (error) {
    console.error("Registration error:", error);

    if (String(error.message).toLowerCase().includes("unique")) {
      return res.status(409).json({
        error: "This email is already registered."
      });
    }

    res.status(500).json({
      error: "Could not create your account."
    });
  }
});


app.post("/api/auth/login", async (req, res) => {
  try {
    const body = req.body || {};
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    const result = await db.execute({
      sql: "SELECT id, email, password_hash FROM users WHERE email = ?",
      args: [email]
    });

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    req.session.userId = Number(user.id);
    req.session.email = user.email;

    res.json({
      user: { id: Number(user.id), email: user.email }
    });

  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Could not sign in." });
  }
});

app.get("/api/auth/me", (req, res) => {
  if (!req.session || !req.session.userId) return res.json({ user: null });
  res.json({ user: { id: req.session.userId, email: req.session.email } });
});

app.get("/api/events", requireAuth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: `SELECT id, title, description, start_at AS startAt, end_at AS endAt, color
            FROM events WHERE user_id = ? ORDER BY start_at ASC`,
      args: [req.session.userId]
    });
    res.json({ events: result.rows });
  } catch (error) {
    console.error("Load events error:", error);
    res.status(500).json({ error: "Could not load events." });
  }
});

app.post("/api/events", requireAuth, async (req, res) => {
  if (!validEvent(req.body)) return res.status(400).json({ error: "Check the event details and try again." });
  try {
    const { title, description = "", startAt, endAt, color = "#4f8cff" } = req.body;
    const result = await db.execute({
      sql: `INSERT INTO events (user_id, title, description, start_at, end_at, color)
            VALUES (?, ?, ?, ?, ?, ?)`,
      args: [req.session.userId, title.trim(), description.trim(), startAt, endAt, color]
    });
    res.status(201).json({ event: { id: Number(result.lastInsertRowid), title: title.trim(), description, startAt, endAt, color } });
  } catch (error) {
    console.error("Create event error:", error);
    res.status(500).json({ error: "Could not save this event." });
  }
});

app.put("/api/events/:id", requireAuth, async (req, res) => {
  if (!validEvent(req.body)) return res.status(400).json({ error: "Check the event details and try again." });
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid event ID." });

  try {
    const { title, description = "", startAt, endAt, color = "#4f8cff" } = req.body;
    const result = await db.execute({
      sql: `UPDATE events SET title = ?, description = ?, start_at = ?, end_at = ?, color = ?
            WHERE id = ? AND user_id = ?`,
      args: [title.trim(), description.trim(), startAt, endAt, color, id, req.session.userId]
    });
    if (Number(result.rowsAffected) === 0) return res.status(404).json({ error: "Event not found." });
    res.json({ ok: true });
  } catch (error) {
    console.error("Update event error:", error);
    res.status(500).json({ error: "Could not update this event." });
  }
});

app.delete("/api/events/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Invalid event ID." });
  try {
    const result = await db.execute({
      sql: "DELETE FROM events WHERE id = ? AND user_id = ?",
      args: [id, req.session.userId]
    });
    if (Number(result.rowsAffected) === 0) return res.status(404).json({ error: "Event not found." });
    res.json({ ok: true });
  } catch (error) {
    console.error("Delete event error:", error);
    res.status(500).json({ error: "Could not delete this event." });
  }
});

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => console.log(`AgendaOS is running on port ${PORT}`));
  })
  .catch((error) => {
    console.error("Could not initialize Turso database:", error);
    process.exit(1);
  });
