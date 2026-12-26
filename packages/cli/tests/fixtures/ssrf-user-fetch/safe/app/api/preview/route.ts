const ALLOWED_HOSTS = new Set(["cdn.example.com", "images.example.com"]);

export async function POST(req: Request) {
  const { url } = await req.json();
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    return new Response("blocked", { status: 400 });
  }
  const res = await fetch(parsed.href);
  return new Response(await res.text());
}
