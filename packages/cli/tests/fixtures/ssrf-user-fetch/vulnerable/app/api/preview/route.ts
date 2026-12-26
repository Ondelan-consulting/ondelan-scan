export async function POST(req: Request) {
  const { url } = await req.json();
  const res = await fetch(url);
  return new Response(await res.text());
}
