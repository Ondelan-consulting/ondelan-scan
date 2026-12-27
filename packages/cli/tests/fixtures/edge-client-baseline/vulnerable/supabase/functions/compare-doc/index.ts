import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const body = await req.json();
  const extracted = extractEventDate(String(body.text ?? ""));
  const mismatch = extracted && extracted !== body.eventDate;
  return new Response(JSON.stringify({ mismatch, extracted }));
});

function extractEventDate(text: string): string | null {
  const m = /\d{4}-\d{2}-\d{2}/.exec(text);
  return m?.[0] ?? null;
}
