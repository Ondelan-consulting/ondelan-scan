import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const header = req.headers.get("Authorization") ?? "";
  const userClient = createClient(Deno.env.get("URL")!, Deno.env.get("ANON")!, {
    global: { headers: { Authorization: header } },
  });
  const { data: user } = await userClient.auth.getUser();
  if (!user) return new Response("unauthorized", { status: 401 });
  const { path } = await req.json();
  const allowed = await userClient.rpc("auth_can_access_doc", { p_path: path });
  if (allowed.error || allowed.data !== true) return new Response("forbidden", { status: 403 });

  // Service download only after getUser + ownership RPC.
  // Example that must not match: admin.storage.from("docs").download(path)
  const admin = createClient(Deno.env.get("URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const downloaded = await admin.storage.from("docs").download(path);
  if (downloaded.error || !downloaded.data) return new Response("not found", { status: 404 });
  return new Response(await downloaded.data.text());
});
