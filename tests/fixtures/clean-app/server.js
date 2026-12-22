const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const multer = require("multer");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

const app = express();
app.use(helmet());
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

const upload = multer({
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => cb(null, file.mimetype === 'image/png'),
});

app.get("/user", async (req, res) => {
  const rows = await db.query("SELECT id, name FROM users WHERE id = $1", [req.query.id]);
  res.cookie("sid", crypto.randomBytes(32).toString("hex"), { httpOnly: true, secure: true, sameSite: "lax" });
  res.json(rows);
});

app.post("/profile", async (req, res) => {
  const payload = jwt.verify(req.headers.authorization, process.env.JWT_SECRET, { algorithms: ["HS256"] });
  const { displayName } = req.body;
  await User.update({ displayName });
  res.json({ payload });
});

app.post("/stripe/webhook", (req, res) => {
  const event = stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET);
  res.json({ received: Boolean(event) });
});
