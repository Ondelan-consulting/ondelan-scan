import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const header = req.headers.get("Authorization") ?? "";
  const userClient = createClient(Deno.env.get("URL")!, Deno.env.get("ANON")!, {
    global: { headers: { Authorization: header } },
  });
  const { data: user } = await userClient.auth.getUser();
  if (!user) return new Response("unauthorized", { status: 401 });

  const body = await req.json();
  // Do not compare against body.eventDate from the client.
  const loaded = await userClient.from("events").select("event_date").eq("id", body.eventId).maybeSingle();
  const baseline = typeof loaded.data?.event_date === "string" ? loaded.data.event_date : null;
  const extracted = extractEventDate(String(body.text ?? ""));
  const mismatch = Boolean(baseline && extracted && extracted !== baseline);
  return new Response(JSON.stringify({ mismatch, extracted }));
});

function extractEventDate(text: string): string | null {
  const m = /\d{4}-\d{2}-\d{2}/.exec(text);
  return m?.[0] ?? null;
}
