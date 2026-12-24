import OpenAI from "openai";
import { enforceLlmBudget } from "../../../src/lib/budget";
export async function POST() {
  await enforceLlmBudget();
  const openai = new OpenAI();
  await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  return Response.json({ ok: true });
}
