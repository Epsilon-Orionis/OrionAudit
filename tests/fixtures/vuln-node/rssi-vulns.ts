import https from "https";

export async function rssiVulnHandlers(req: any, res: any, User: any) {
  // NOSQL-001: raw req.body passed to Mongoose findOne
  const user = await User.findOne(req.body);

  // TLS-001: disable TLS certificate verification
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  const agent = new https.Agent({ rejectUnauthorized: false });

  // CRYPTO-003: predictable RNG for security token
  const resetToken = Math.random().toString(36).slice(2);

  // SEC-011: hardcoded DB URL with embedded password
  const dbUrl = "postgresql://admin:RssiFakeDbPass2026!@db.internal:5432/prod";

  // PROTO-001: prototype pollution via dynamic __proto__ assignment
  const target: any = {};
  target["__proto__"][req.body.key] = req.body.value;

  // LOG-001: logging sensitive password and authorization header
  console.log("Auth debug:", req.body.password, req.headers.authorization);

  res.json({ user, agent: Boolean(agent), resetToken, dbUrl });
}
