import OpenAI from "openai";
export async function POST(req: Request) {
  const openai = new OpenAI();
  const { prompt } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  });
  return Response.json(completion);
}
