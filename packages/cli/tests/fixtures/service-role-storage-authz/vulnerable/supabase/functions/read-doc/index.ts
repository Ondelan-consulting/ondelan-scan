import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const { path } = await req.json();
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const privileged = createClient(Deno.env.get("URL")!, key);
  const downloaded = await privileged.storage.from("docs").download(path);
  const userClient = createClient(Deno.env.get("URL")!, Deno.env.get("ANON")!, {
    global: { headers: { Authorization: req.headers.get("Authorization") ?? "" } },
  });
  const { data: user } = await userClient.auth.getUser();
  if (!user) return new Response("unauthorized", { status: 401 });
  return new Response(await downloaded.data?.text());
});
