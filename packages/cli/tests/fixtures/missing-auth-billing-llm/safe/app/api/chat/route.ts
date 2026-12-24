import OpenAI from "openai";
export async function POST() {
  const user = await getUser();
  if (!user) return new Response("unauthorized", { status: 401 });
  const openai = new OpenAI();
  await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  return Response.json({ ok: true });
}
async function getUser() { return { id: "u1" }; }
