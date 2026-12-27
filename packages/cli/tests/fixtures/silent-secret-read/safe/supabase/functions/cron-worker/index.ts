import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get("URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const presented = req.headers.get("x-cron-secret") ?? "";
  /**
   * Bad pattern (must not match in comments):
   * const { data } = await admin.rpc("app_vault_secret");
   * const secret = data ?? "";
   */
  const { data, error: err } = await admin.rpc("app_vault_secret");
  if (err) return new Response("unavailable", { status: 503 });
  const secret = typeof data === "string" ? data : "";
  if (!presented || !secret || presented !== secret) {
    return new Response("unauthorized", { status: 401 });
  }
  return new Response(JSON.stringify({ ok: true }));
});
