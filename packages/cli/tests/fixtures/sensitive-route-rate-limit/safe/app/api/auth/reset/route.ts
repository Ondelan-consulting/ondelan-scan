import { Ratelimit } from "@upstash/ratelimit";

const ratelimit = new Ratelimit({ limiter: Ratelimit.slidingWindow(5, "15 m") });

export async function POST(req: Request) {
  const ip = req.headers.get("x-forwarded-for") ?? "unknown";
  const { success } = await ratelimit.limit(ip);
  if (!success) return new Response("too many requests", { status: 429 });
  const { email } = await req.json();
  await sendResetEmail(email);
  return Response.json({ ok: true });
}

async function sendResetEmail(_email: string) {
  return;
}
