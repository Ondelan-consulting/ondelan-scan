import { createClient } from "https://esm.sh/@supabase/supabase-js";
const admin = createClient(Deno.env.get("URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  const { user_id } = await req.json();
  const { data } = await admin.from("profiles").select("*").eq("id", user_id);
  return new Response(JSON.stringify(data));
});
