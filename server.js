const express = require("express");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const initSqlJs = require("sql.js");

const PORT = process.env.PORT || 3000;
const DB_PATH = path.join(__dirname, "data.sqlite");

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

function classifyTask(urgent, important) {
  if (urgent === "high" && important === "high") return 1;
  if (urgent === "low" && important === "high") return 2;
  if (urgent === "high" && important === "low") return 3;
  return 4;
}

function hashPassword(password) {
  return crypto.createHash("sha256").update(password).digest("hex");
}

function createToken() {
  return crypto.randomBytes(24).toString("hex");
}

function rowsFromResult(result) {
  if (!result || result.length === 0) return [];
  const [{ columns, values }] = result;
  return values.map((valueRow) => {
    const row = {};
    columns.forEach((column, index) => {
      row[column] = valueRow[index];
    });
    return row;
  });
}

async function main() {
  const SQL = await initSqlJs({
    locateFile: (file) => path.join(__dirname, "node_modules", "sql.js", "dist", file)
  });

  const db = fs.existsSync(DB_PATH)
    ? new SQL.Database(fs.readFileSync(DB_PATH))
    : new SQL.Database();

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      urgent TEXT NOT NULL CHECK (urgent IN ('high', 'low')),
      important TEXT NOT NULL CHECK (important IN ('high', 'low')),
      quadrant INTEGER NOT NULL CHECK (quadrant IN (1,2,3,4)),
      done INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );
  `);

  function saveDb() {
    const buffer = Buffer.from(db.export());
    fs.writeFileSync(DB_PATH, buffer);
  }

  function getUserByUsername(username) {
    const result = db.exec("SELECT id, username, password_hash FROM users WHERE username = ?", [username]);
    const rows = rowsFromResult(result);
    return rows[0] || null;
  }

  function getUserByToken(token) {
    const result = db.exec(`
      SELECT u.id, u.username
      FROM sessions s
      INNER JOIN users u ON s.user_id = u.id
      WHERE s.token = ?
    `, [token]);
    const rows = rowsFromResult(result);
    return rows[0] || null;
  }

  function authMiddleware(req, res, next) {
    const auth = req.headers.authorization || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!token) return res.status(401).json({ message: "未登录或登录已失效" });
    const user = getUserByToken(token);
    if (!user) return res.status(401).json({ message: "无效令牌，请重新登录" });
    req.user = user;
    req.token = token;
    next();
  }

  function getAllTasksByUserId(userId) {
    const result = db.exec(`
      SELECT id, name, urgent, important, quadrant, done, created_at
      FROM tasks
      WHERE user_id = ?
      ORDER BY created_at DESC, id DESC
    `, [userId]);

    return rowsFromResult(result).map((row) => ({
      id: row.id,
      name: row.name,
      urgent: row.urgent,
      important: row.important,
      quadrant: row.quadrant,
      done: Boolean(row.done),
      timestamp: row.created_at
    }));
  }

  function ensureTasksUserIdColumn(adminId) {
    const columnsResult = db.exec("PRAGMA table_info(tasks)");
    const columns = rowsFromResult(columnsResult).map((row) => String(row.name));
    if (columns.includes("user_id")) return;
    db.run("ALTER TABLE tasks ADD COLUMN user_id INTEGER NOT NULL DEFAULT 0");
    const stmt = db.prepare("UPDATE tasks SET user_id = ? WHERE user_id = 0");
    stmt.run([adminId]);
    stmt.free();
    saveDb();
  }

  function seedAdminAndTasks() {
    const now = Date.now();
    let admin = getUserByUsername("admin");
    if (!admin) {
      const stmt = db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)");
      stmt.run(["admin", hashPassword("123"), now]);
      stmt.free();
      saveDb();
      admin = getUserByUsername("admin");
    }

    ensureTasksUserIdColumn(admin.id);

    const taskCountResult = db.exec("SELECT COUNT(*) AS count FROM tasks WHERE user_id = ?", [admin.id]);
    const taskCount = Number(rowsFromResult(taskCountResult)[0]?.count || 0);
    if (taskCount > 0) return;

    const samples = [
      { name: "完成今日日报", urgent: "high", important: "high" },
      { name: "准备下周项目计划", urgent: "low", important: "high" },
      { name: "处理邮件收件箱", urgent: "high", important: "low" },
      { name: "整理桌面文件", urgent: "low", important: "low" }
    ];

    const insertStmt = db.prepare(`
      INSERT INTO tasks (user_id, name, urgent, important, quadrant, done, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    samples.forEach((item, index) => {
      insertStmt.run([
        admin.id,
        item.name,
        item.urgent,
        item.important,
        classifyTask(item.urgent, item.important),
        0,
        now - index * 1000
      ]);
    });
    insertStmt.free();
    saveDb();
  }

  seedAdminAndTasks();

  app.get("/api/health", (req, res) => {
    res.json({ ok: true });
  });

  app.post("/api/auth/register", (req, res) => {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "").trim();
    if (!username || !password) {
      return res.status(400).json({ message: "用户名和密码不能为空" });
    }
    if (username.length < 3) {
      return res.status(400).json({ message: "用户名至少 3 位" });
    }
    if (password.length < 3) {
      return res.status(400).json({ message: "密码至少 3 位" });
    }
    if (getUserByUsername(username)) {
      return res.status(409).json({ message: "用户名已存在" });
    }

    const stmt = db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)");
    stmt.run([username, hashPassword(password), Date.now()]);
    stmt.free();
    saveDb();
    return res.status(201).json({ ok: true });
  });

  app.post("/api/auth/login", (req, res) => {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "").trim();
    const user = getUserByUsername(username);
    if (!user || user.password_hash !== hashPassword(password)) {
      return res.status(401).json({ message: "用户名或密码错误" });
    }

    const token = createToken();
    const stmt = db.prepare("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)");
    stmt.run([token, user.id, Date.now()]);
    stmt.free();
    saveDb();

    return res.json({
      token,
      user: { id: user.id, username: user.username }
    });
  });

  app.post("/api/auth/logout", authMiddleware, (req, res) => {
    const stmt = db.prepare("DELETE FROM sessions WHERE token = ?");
    stmt.run([req.token]);
    stmt.free();
    saveDb();
    return res.json({ ok: true });
  });

  app.get("/api/auth/me", authMiddleware, (req, res) => {
    return res.json({ user: req.user });
  });

  app.get("/api/tasks", authMiddleware, (req, res) => {
    res.json({ tasks: getAllTasksByUserId(req.user.id) });
  });

  app.post("/api/tasks", authMiddleware, (req, res) => {
    const { name, urgent, important } = req.body || {};
    const taskName = String(name || "").trim();
    if (!taskName) {
      return res.status(400).json({ message: "任务名称不能为空" });
    }
    if (!["high", "low"].includes(urgent) || !["high", "low"].includes(important)) {
      return res.status(400).json({ message: "任务维度参数不正确" });
    }

    const now = Date.now();
    const quadrant = classifyTask(urgent, important);
    const stmt = db.prepare(`
      INSERT INTO tasks (user_id, name, urgent, important, quadrant, done, created_at)
      VALUES (?, ?, ?, ?, ?, 0, ?)
    `);
    stmt.run([req.user.id, taskName, urgent, important, quadrant, now]);
    stmt.free();
    saveDb();

    const idResult = db.exec("SELECT last_insert_rowid() AS id");
    const id = rowsFromResult(idResult)[0].id;
    return res.status(201).json({
      task: {
        id,
        name: taskName,
        urgent,
        important,
        quadrant,
        done: false,
        timestamp: now
      }
    });
  });

  app.patch("/api/tasks/:id", authMiddleware, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) {
      return res.status(400).json({ message: "任务 id 无效" });
    }
    const { done } = req.body || {};
    if (typeof done !== "boolean") {
      return res.status(400).json({ message: "done 必须是布尔值" });
    }

    const stmt = db.prepare("UPDATE tasks SET done = ? WHERE id = ? AND user_id = ?");
    stmt.run([done ? 1 : 0, id, req.user.id]);
    stmt.free();
    saveDb();
    return res.json({ ok: true });
  });

  app.delete("/api/tasks/:id", authMiddleware, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) {
      return res.status(400).json({ message: "任务 id 无效" });
    }
    const stmt = db.prepare("DELETE FROM tasks WHERE id = ? AND user_id = ?");
    stmt.run([id, req.user.id]);
    stmt.free();
    saveDb();
    return res.json({ ok: true });
  });

  app.delete("/api/tasks", authMiddleware, (req, res) => {
    const stmt = db.prepare("DELETE FROM tasks WHERE user_id = ?");
    stmt.run([req.user.id]);
    stmt.free();
    saveDb();
    return res.json({ ok: true });
  });

  app.listen(PORT, () => {
    console.log(`TaskPlanner server running at http://localhost:${PORT}`);
  });
}

main().catch((err) => {
  console.error("服务启动失败:", err);
  process.exit(1);
});
