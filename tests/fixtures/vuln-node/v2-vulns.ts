import { Server } from "socket.io";
import { ApolloServer } from "@apollo/server";
import { NextResponse } from "next/server";
import ejs from "ejs";

export function setupUnsafeApi(app: any, httpServer: any, document: any, typeDefs: any, resolvers: any) {
  SwaggerModule.setup("docs", app, document);
  const gql = new ApolloServer({ typeDefs, resolvers, introspection: true });
  const io = new Server(httpServer, { cors: { origin: "*" } });

  app.post("/api/auth/login", (req: any, res: any) => {
    const html = ejs.render(req.body.template, {});
    const parsed = xmlParser.parse(req.body.xml, { noent: true });
    res.json({ html, parsed, gql: Boolean(gql), io: Boolean(io) });
  });
}

export function oauthCallback(searchParams: URLSearchParams) {
  return NextResponse.redirect(searchParams.get("redirect_uri")!);
}
