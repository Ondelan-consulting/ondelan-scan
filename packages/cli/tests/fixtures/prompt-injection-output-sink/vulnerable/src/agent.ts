import OpenAI from "openai";
const openai = new OpenAI();
export async function run(userInput: string, db: { query: (s: string) => Promise<unknown> }) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: userInput }],
  });
  const sql = completion.choices[0].message.content;
  return db.query(sql);
}
