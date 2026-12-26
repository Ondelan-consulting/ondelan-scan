import OpenAI from "openai";
const openai = new OpenAI();

export async function HtmlNote(userInput: string) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: userInput }],
  });
  const llmOutput = completion.choices[0].message.content ?? "";
  return <div dangerouslySetInnerHTML={{ __html: llmOutput }} />;
}
