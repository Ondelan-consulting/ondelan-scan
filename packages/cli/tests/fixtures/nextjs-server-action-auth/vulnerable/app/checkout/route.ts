import { createClient } from "@supabase/supabase-js";

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);

export async function POST(req: Request) {
  const body = await req.json();
  await supabase.from("orders").update({ status: "paid" }).eq("id", body.id);
  return Response.json({ ok: true });
}
