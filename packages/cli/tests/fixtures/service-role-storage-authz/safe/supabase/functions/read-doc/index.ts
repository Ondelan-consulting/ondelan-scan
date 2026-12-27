import { createClient } from "https://esm.sh/@supabase/supabase-js";

const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const privileged = createClient(Deno.env.get("URL")!, key);

async function fetchObject(path: string) {
  return privileged.storage.from("docs").download(path);
}

Deno.serve(async (req) => {
  const header = req.headers.get("Authorization") ?? "";
  const userClient = createClient(Deno.env.get("URL")!, Deno.env.get("ANON")!, {
    global: { headers: { Authorization: header } },
  });
  const { data: user } = await userClient.auth.getUser();
  if (!user) return new Response("unauthorized", { status: 401 });
  const { path } = await req.json();
  const allowed = await userClient.rpc("can_read_object", { p_path: path });
  if (allowed.error || allowed.data !== true) return new Response("forbidden", { status: 403 });

  // Helper is defined above; the call runs after auth.
  const downloaded = await fetchObject(path);
  if (downloaded.error || !downloaded.data) return new Response("not found", { status: 404 });
  // User-scoped client must not be attributed to the service-role client.
  await userClient.storage.from("docs").download(path);
  return new Response(await downloaded.data.text());
});
