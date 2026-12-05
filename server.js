
require("dotenv").config();

const express = require("express");
const cookieSession = require("cookie-session");
const bcrypt = require("bcryptjs");
const path = require("path");
const { createClient } = require("@libsql/client");

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));

const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN
});

app.use(cookieSession({
  name: "agenda_session",
  keys: [process.env.SESSION_SECRET],
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  maxAge: 7 * 24 * 60 * 60 * 1000
}));

app.use(express.static(path.join(__dirname, "public")));

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: "Please sign in to continue." });
  }
  next();
}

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
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);
}

function validateEvent(body) {
  const title = typeof body.title === "string" ? body.title.trim() : "";
  const description = typeof body.description === "string" ? body.description : "";
  const start = new Date(body.startAt);
  const end = new Date(body.endAt);
  const color = typeof body.color === "string" ? body.color : "#4f8cff";

  if (!title) return { error: "Event title is required." };
  if (!body.startAt || isNaN(start.getTime())) return { error: "Invalid start date." };
  if (!body.endAt || isNaN(end.getTime())) return { error: "Invalid end date." };
  if (end < start) return { error: "End time must be after start time." };
  if (!/^#[0-9a-fA-F]{6}$/.test(color)) return { error: "Invalid event color." };

  return {
    value: {
      title,
      description,
      startAt: start.toISOString(),
      endAt: end.toISOString(),
      color
    }
  };
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, provider: "Turso" });
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const body = req.body || {};
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters." });
    }

    const hash = await bcrypt.hash(password, 12);
    const result = await db.execute({
      sql: "INSERT INTO users (email, password_hash) VALUES (?, ?)",
      args: [email, hash]
    });

    const id = Number(result.lastInsertRowid);
    req.session.userId = id;
    req.session.email = email;

    res.status(201).json({ user: { id, email } });
  } catch (error) {
    if (String(error.message).toLowerCase().includes("unique")) {
      return res.status(409).json({ error: "This email already has an account." });
    }
    console.error("Registration error:", error);
    res.status(500).json({ error: "Could not create your account." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const body = req.body || {};
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    const result = await db.execute({
      sql: "SELECT id, email, password_hash FROM users WHERE email = ? LIMIT 1",
      args: [email]
    });

    const account = result.rows[0];

    if (!account || !(await bcrypt.compare(password, account.password_hash))) {
      return res.status(401).json({ error: "Incorrect email or password." });
    }

    req.session.userId = Number(account.id);
    req.session.email = account.email;

    res.json({ user: { id: Number(account.id), email: account.email } });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Could not sign in." });
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: "SELECT id, email FROM users WHERE id = ? LIMIT 1",
      args: [req.session.userId]
    });

    const user = result.rows[0];
    if (!user) {
      req.session = null;
      return res.status(401).json({ error: "Please sign in to continue." });
    }

    res.json({ user: { id: Number(user.id), email: user.email } });
  } catch (error) {
    console.error("Session error:", error);
    res.status(500).json({ error: "Could not verify your session." });
  }
});

app.post("/api/auth/logout", (req, res) => {
  req.session = null;
  res.json({ ok: true });
});

app.get("/api/events", requireAuth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: `SELECT id, title, description,
                   start_at AS startAt,
                   end_at AS endAt, color
            FROM events
            WHERE user_id = ?
            ORDER BY start_at ASC`,
      args: [req.session.userId]
    });

    res.json({
      events: result.rows.map(event => ({
        ...event,
        id: Number(event.id)
      }))
    });
  } catch (error) {
    console.error("Load events error:", error);
    res.status(500).json({ error: "Could not load events." });
  }
});

app.post("/api/events", requireAuth, async (req, res) => {
  try {
    const checked = validateEvent(req.body || {});
    if (checked.error) return res.status(400).json({ error: checked.error });

    const e = checked.value;
    const result = await db.execute({
      sql: `INSERT INTO events
        (user_id, title, description, start_at, end_at, color)
        VALUES (?, ?, ?, ?, ?, ?)`,
      args: [req.session.userId, e.title, e.description, e.startAt, e.endAt, e.color]
    });

    res.status(201).json({ event: { id: Number(result.lastInsertRowid), ...e } });
  } catch (error) {
    console.error("Create event error:", error);
    res.status(500).json({ error: "Could not create event." });
  }
});

app.put("/api/events/:id", requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid event ID." });
    }

    const checked = validateEvent(req.body || {});
    if (checked.error) return res.status(400).json({ error: checked.error });

    const e = checked.value;
    const result = await db.execute({
      sql: `UPDATE events
        SET title = ?, description = ?, start_at = ?, end_at = ?, color = ?
        WHERE id = ? AND user_id = ?`,
      args: [e.title, e.description, e.startAt, e.endAt, e.color, id, req.session.userId]
    });

    if (Number(result.rowsAffected) === 0) {
      return res.status(404).json({ error: "Event not found." });
    }

    res.json({ event: { id, ...e } });
  } catch (error) {
    console.error("Update event error:", error);
    res.status(500).json({ error: "Could not update event." });
  }
});

app.delete("/api/events/:id", requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id <= 0) {
      return res.status(400).json({ error: "Invalid event ID." });
    }

    const result = await db.execute({
      sql: "DELETE FROM events WHERE id = ? AND user_id = ?",
      args: [id, req.session.userId]
    });

    if (Number(result.rowsAffected) === 0) {
      return res.status(404).json({ error: "Event not found." });
    }

    res.json({ ok: true });
  } catch (error) {
    console.error("Delete event error:", error);
    res.status(500).json({ error: "Could not delete event." });
  }
});

initializeDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("AgendaOS running on port " + PORT);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
