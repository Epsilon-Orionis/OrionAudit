"use client";
import OpenAI from "openai";

export function ChatWidget() {
  const client = new OpenAI({ apiKey: 'demo', dangerouslyAllowBrowser: true });
  return Boolean(client);
}
