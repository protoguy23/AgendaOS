
require("dotenv").config();

const express = require("express");
const cookieSession = require("cookie-session");
const bcrypt = require("bcryptjs");
const { createClient } = require("@libsql/client");

const app = express();
const PORT = process.env.PORT || 3000;

if (!process.env.TURSO_DATABASE_URL || !process.env.TURSO_AUTH_TOKEN) {
  throw new Error("Missing Turso database environment variables.");
}

if (!process.env.SESSION_SECRET) {
  throw new Error("Missing SESSION_SECRET environment variable.");
}

const db = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN
});

app.set("trust proxy", 1);
app.use(express.json({ limit: "20kb" }));

app.use(cookieSession({
  name: "agenda_session",
  keys: [process.env.SESSION_SECRET],
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  maxAge: 7 * 24 * 60 * 60 * 1000
}));

app.use(express.static("public"));

async function initializeDatabase() {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL
    )
  `);

  await db.execute(`
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      event_date TEXT NOT NULL,
      event_time TEXT DEFAULT '',
      FOREIGN KEY (user_id) REFERENCES users(id)
    )
  `);
}

function requireAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: "Please log in first." });
  }
  next();
}

// Health check
app.get("/api/health", (req, res) => {
  res.json({ ok: true, provider: "Turso" });
});

// Register
app.post("/api/auth/register", async (req, res) => {
  try {
    const body = req.body || {};
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!email || !email.includes("@")) {
      return res.status(400).json({ error: "Enter a valid email." });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: "Password must have at least 8 characters."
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
    if (String(error.message).toLowerCase().includes("unique")) {
      return res.status(409).json({
        error: "An account with that email already exists."
      });
    }

    console.error("Registration error:", error);
    res.status(500).json({ error: "Could not create your account." });
  }
});

// Login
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
      return res.status(401).json({ error: "Incorrect email or password." });
    }

    req.session.userId = Number(user.id);
    req.session.email = user.email;

    res.json({ user: { id: Number(user.id), email: user.email } });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Could not log in." });
  }
});

// Current account
app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({
    user: {
      id: req.session.userId,
      email: req.session.email
    }
  });
});

// Logout
app.post("/api/auth/logout", (req, res) => {
  req.session = null;
  res.json({ ok: true });
});

// List this user's events
app.get("/api/events", requireAuth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: `SELECT id, title, description, event_date, event_time
            FROM events WHERE user_id = ? ORDER BY event_date, event_time`,
      args: [req.session.userId]
    });

    res.json({ events: result.rows });
  } catch (error) {
    console.error("Events error:", error);
    res.status(500).json({ error: "Could not load events." });
  }
});

// Create event
app.post("/api/events", requireAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const title = String(body.title || "").trim();
    const description = String(body.description || "");
    const eventDate = String(body.event_date || "");
    const eventTime = String(body.event_time || "");

    if (!title || !eventDate) {
      return res.status(400).json({
        error: "Title and date are required."
      });
    }

    const result = await db.execute({
      sql: `INSERT INTO events
            (user_id, title, description, event_date, event_time)
            VALUES (?, ?, ?, ?, ?)`,
      args: [req.session.userId, title, description, eventDate, eventTime]
    });

    res.status(201).json({ id: Number(result.lastInsertRowid) });
  } catch (error) {
    console.error("Create event error:", error);
    res.status(500).json({ error: "Could not create event." });
  }
});

// Delete only this user's event
app.delete("/api/events/:id", requireAuth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: "DELETE FROM events WHERE id = ? AND user_id = ?",
      args: [Number(req.params.id), req.session.userId]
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
      console.log(`AgendaOS running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
