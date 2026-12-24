import OpenAI from "openai";
const openai = new OpenAI();
export async function run(userInput: string, db: { query: (s: string, p: unknown[]) => Promise<unknown> }) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: userInput }],
  });
  const text = completion.choices[0].message.content ?? "";
  return db.query("insert into public.notes (body) values ($1)", [text]);
}
