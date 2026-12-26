const path = require("node:path");
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const bcrypt = require("bcryptjs");
const { rateLimit } = require("express-rate-limit");
const helmet = require("helmet");
const { Pool } = require("pg");

const app = express();
const isProduction = process.env.NODE_ENV === "production";
const port = Number(process.env.PORT || 3000);
const sessionSecret = process.env.SESSION_SECRET;

if (isProduction && (!sessionSecret || sessionSecret.length < 32)) {
  throw new Error("SESSION_SECRET must be set to a random value of at least 32 characters.");
}
if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isProduction ? { rejectUnauthorized: false } : false,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000
});

app.set("trust proxy", isProduction ? 1 : false);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "restaurant.sid",
  secret: sessionSecret || "development-only-session-secret-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Please wait a few minutes and try again." }
});

function validEmail(value) {
  return typeof value === "string" && value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function requireManager(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Sign in to continue." });
  if (req.session.role !== "manager") return res.status(403).json({ error: "Manager access is required." });
  next();
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true });
  } catch (error) {
    console.error("Health check failed:", error);
    res.status(503).json({ ok: false });
  }
});

app.get("/api/auth/status", async (_req, res) => {
  try {
    const result = await pool.query("SELECT EXISTS (SELECT 1 FROM app_users) AS configured");
    res.json({
      needsSetup: !result.rows[0].configured,
      signedIn: Boolean(_req.session.userId),
      user: _req.session.user || null
    });
  } catch (error) {
    console.error("Could not check authentication status:", error);
    res.status(500).json({ error: "Could not check sign-in status." });
  }
});

app.post("/api/auth/setup", loginLimiter, async (req, res) => {
  const { email, password, name } = req.body || {};
  if (!validEmail(email) || typeof password !== "string" || password.length < 12 ||
      password.length > 128 || typeof name !== "string" || name.trim().length < 2 ||
      name.trim().length > 100) {
    return res.status(400).json({ error: "Enter a valid email, your name, and a password of at least 12 characters." });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE app_users IN EXCLUSIVE MODE");
    const count = await client.query("SELECT COUNT(*)::int AS count FROM app_users");
    if (count.rows[0].count !== 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Initial setup is already complete. Sign in instead." });
    }
    const hash = await bcrypt.hash(password, 12);
    const created = await client.query(
      "INSERT INTO app_users (email, display_name, password_hash, role) VALUES ($1, $2, $3, 'manager') RETURNING id, email, display_name, role",
      [email.trim().toLowerCase(), name.trim(), hash]
    );
    await client.query("COMMIT");
    req.session.userId = created.rows[0].id;
    req.session.role = created.rows[0].role;
    req.session.user = { email: created.rows[0].email, name: created.rows[0].display_name };
    req.session.save(error => {
      if (error) {
        console.error("Could not save initial session:", error);
        return res.status(500).json({ error: "Account created, but the session could not be started. Please sign in." });
      }
      res.status(201).json({ user: req.session.user });
    });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    if (error.code === "23505") return res.status(409).json({ error: "An account with that email already exists." });
    console.error("Initial account setup failed:", error);
    res.status(500).json({ error: "Could not complete account setup." });
  } finally {
    client.release();
  }
});

app.post("/api/auth/login", loginLimiter, async (req, res) => {
  const { email, password } = req.body || {};
  if (!validEmail(email) || typeof password !== "string" || password.length > 128) {
    return res.status(400).json({ error: "Enter your email and password." });
  }
  try {
    const result = await pool.query(
      "SELECT id, email, display_name, role, password_hash FROM app_users WHERE email = $1",
      [email.trim().toLowerCase()]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Email or password is not correct." });
    }
    req.session.regenerate(error => {
      if (error) {
        console.error("Could not start sign-in session:", error);
        return res.status(500).json({ error: "Could not sign in right now." });
      }
      req.session.userId = user.id;
      req.session.role = user.role;
      req.session.user = { email: user.email, name: user.display_name };
      req.session.save(saveError => {
        if (saveError) {
          console.error("Could not save sign-in session:", saveError);
          return res.status(500).json({ error: "Could not sign in right now." });
        }
        res.json({ user: req.session.user });
      });
    });
  } catch (error) {
    console.error("Sign-in failed:", error);
    res.status(500).json({ error: "Could not sign in right now." });
  }
});

app.post("/api/auth/logout", requireManager, (req, res, next) => {
  req.session.destroy(error => {
    if (error) return next(error);
    res.clearCookie("restaurant.sid", { httpOnly: true, secure: isProduction, sameSite: "lax" });
    res.status(204).end();
  });
});

app.get("/api/state", requireManager, async (_req, res) => {
  try {
    const result = await pool.query("SELECT version, payload FROM restaurant_state WHERE id = 1");
    res.json(result.rows[0] || { version: 0, payload: null });
  } catch (error) {
    console.error("Could not read restaurant data:", error);
    res.status(500).json({ error: "Could not load restaurant data." });
  }
});

app.put("/api/state", requireManager, async (req, res) => {
  const expectedVersion = Number(req.get("If-Match"));
  const payload = req.body;
  if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 0 ||
      !payload || typeof payload !== "object" || Array.isArray(payload) ||
      !["menu", "orders", "team", "quality", "reviews"].every(key => Array.isArray(payload[key]))) {
    return res.status(400).json({ error: "Restaurant data or revision is invalid." });
  }
  try {
    const result = await pool.query(
      `INSERT INTO restaurant_state (id, version, payload, updated_at)
       VALUES (1, 1, $1::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE
         SET version = restaurant_state.version + 1,
             payload = EXCLUDED.payload,
             updated_at = NOW()
       WHERE restaurant_state.version = $2
       RETURNING version`,
      [JSON.stringify(payload), expectedVersion]
    );
    if (!result.rowCount) {
      return res.status(409).json({ error: "The data changed in another session. Reload the latest records before saving." });
    }
    res.json({ version: result.rows[0].version });
  } catch (error) {
    console.error("Could not save restaurant data:", error);
    res.status(500).json({ error: "Could not save restaurant data." });
  }
});

app.get("/config.js", (_req, res) => {
  res.type("application/javascript").send("window.RESTAURANT_BACKEND = true;");
});

app.use(express.static(path.join(__dirname), { index: "index.html", dotfiles: "deny" }));
app.get("*splat", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));

app.use((error, _req, res, _next) => {
  console.error("Request failed:", error);
  if (res.headersSent) return;
  res.status(500).json({ error: "An unexpected server error occurred." });
});

async function start() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('manager')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS restaurant_state (
      id SMALLINT PRIMARY KEY CHECK (id = 1),
      version BIGINT NOT NULL DEFAULT 0,
      payload JSONB,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    INSERT INTO restaurant_state (id, version, payload)
    VALUES (1, 0, NULL) ON CONFLICT (id) DO NOTHING;
  `);
  app.listen(port, "0.0.0.0", () => console.log(`Restaurant desk listening on port ${port}`));
}

start().catch(error => {
  console.error("Could not start the restaurant desk:", error);
  process.exitCode = 1;
});
