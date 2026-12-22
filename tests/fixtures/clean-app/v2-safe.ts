import { Server } from "socket.io";
import { ApolloServer } from "@apollo/server";
import { NextResponse } from "next/server";
import ejs from "ejs";

export function setupSafeApi(app: any, httpServer: any, document: any, typeDefs: any, resolvers: any, loginRateLimiter: any) {
  if (process.env.NODE_ENV !== "production") {
    SwaggerModule.setup("docs", app, document);
  }
  const gql = new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== "production" });
  const io = new Server(httpServer, { cors: { origin: ["https://app.example.com"] } });

  app.post("/api/auth/login", loginRateLimiter, (req: any, res: any) => {
    const html = ejs.renderFile("views/email.ejs", { name: req.body.name });
    const parsed = xmlParser.parse(req.body.xml, { noent: false });
    res.cookie("theme_hint", "dark", { httpOnly: false, secure: true, sameSite: "lax", maxAge: 300 });
    console.log("Password updated successfully");
    res.json({ html, parsed, gql: Boolean(gql), io: Boolean(io) });
  });
}

export function safeOauthCallback(req: any, returnUrl: string) {
  if (isSafeRedirect(returnUrl)) {
    return NextResponse.redirect(new URL(returnUrl, req.nextUrl.origin));
  }
  return NextResponse.redirect(new URL("/", req.nextUrl.origin));
}
