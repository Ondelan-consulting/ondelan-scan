import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const presented = req.headers.get("x-cron-secret") ?? "";
  const expected = Deno.env.get("CRON_SECRET") ?? "";
  if (!expected || presented !== expected) {
    return new Response("unauthorized", { status: 401 });
  }
  const { path } = await req.json();
  const privileged = createClient(
    Deno.env.get("URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  );
  const downloaded = await privileged.storage.from("docs").download(path);
  if (downloaded.error || !downloaded.data) return new Response("not found", { status: 404 });
  return new Response(await downloaded.data.text());
});
