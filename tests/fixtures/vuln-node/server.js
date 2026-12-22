const express = require("express");
const cors = require("cors");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");

const app = express();
const JWT_SECRET = "SuperSecretJwtPassphrase2026!";
const DB_URL = "postgresql://admin:DbPass998877Secret@db.internal:5432/app";
const upload = multer({ dest: 'uploads/' });

app.use(cors({ origin: true, credentials: true }));

app.get("/user", async (req, res) => {
  const id = req.query.id;
  const rows = await db.query(`SELECT * FROM users WHERE id = ${id}`);
  res.cookie("sid", "123", { httpOnly: false, secure: false });
  res.json(rows);
});

app.get("/run", (req, res) => {
  const out = eval(req.query.expr);
  exec(`ls ${req.query.dir}`);
  res.send(out);
});

app.get("/file", (req, res) => {
  const p = path.join("/srv/files", req.query.name);
  res.send(fs.readFileSync(p));
});

app.get("/proxy", async (req, res) => {
  const r = await fetch(req.query.url, { agent: { rejectUnauthorized: false } });
  res.send(await r.text());
});

app.post("/profile", async (req, res) => {
  const payload = jwt.decode(req.headers.authorization);
  const resetToken = Math.random().toString(36).slice(2);
  await User.update(req.body);
  res.json({ payload, resetToken });
});

app.post("/stripe/webhook", (req, res) => {
  handlePayment(req.body);
  res.sendStatus(200);
});

app.post("/ai", async (req, res) => {
  const messages = [{ role: "system", content: "You help: " + req.body.prompt }];
  const aiResponse = await callModel(messages);
  eval(aiResponse);
  res.send(aiResponse);
});

app.get("/go", (req, res) => {
  res.redirect(req.query.next);
});
