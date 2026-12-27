import { createClient } from "https://esm.sh/@supabase/supabase-js";

Deno.serve(async (req) => {
  const header = req.headers.get("Authorization") ?? "";
  const userClient = createClient(Deno.env.get("URL")!, Deno.env.get("ANON")!, {
    global: { headers: { Authorization: header } },
  });
  const { data: user } = await userClient.auth.getUser();
  if (!user) return new Response("unauthorized", { status: 401 });

  const body = await req.json();
  const { title, markdown } = body;
  const member = await userClient
    .from("org_members")
    .select("role")
    .eq("user_id", user.id)
    .maybeSingle();
  if (member.data?.role !== "admin") return new Response("forbidden", { status: 403 });
  const priced = await userClient.from("plans").select("amount").eq("id", body.planId).maybeSingle();
  await userClient.from("posts").insert({
    title,
    markdown,
    amount: priced.data?.amount ?? 0,
    owner_id: user.id,
  });
  return new Response(JSON.stringify({ ok: true }));
});
