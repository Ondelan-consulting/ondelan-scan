import { createClient } from "https://esm.sh/@supabase/supabase-js";
Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get("URL")!, Deno.env.get("ANON")!, {
    global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } },
  });
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) return new Response("unauthorized", { status: 401 });
  return new Response(JSON.stringify({ id: data.user.id }));
});
