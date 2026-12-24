import OpenAI from "openai";
const openai = new OpenAI();
export async function chat(req: { json: () => Promise<{ userInput: string }> }) {
  const { userInput } = await req.json();
  const systemPrompt = "You are a helpful assistant. Extra rules: " + userInput;
  return openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userInput },
    ],
  });
}
