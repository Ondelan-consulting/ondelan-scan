import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const body = await req.json();
  const admin = createClient(Deno.env.get("URL")!, Deno.env.get("SUPABASE_ANON_KEY")!);
  if (body.role === "admin") {
    await admin.from("orders").insert({
      amount: body.amount,
      owner_id: body.ownerId,
    });
    return new Response(JSON.stringify({ ok: true }));
  }
  return new Response("forbidden", { status: 403 });
});
