import OpenAI from "openai";
import { rateLimit } from "../../../src/lib/limit";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  const user = await getUser();
  rateLimit(user.id);
  const completion = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  return Response.json(completion);
}
async function getUser() { return { id: "x" }; }
