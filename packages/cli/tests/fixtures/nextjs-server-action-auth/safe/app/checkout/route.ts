import { getServerSession } from "next-auth";
import { createClient } from "@supabase/supabase-js";

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);

export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) return new Response("unauthorized", { status: 401 });
  const body = await req.json();
  await supabase.from("orders").update({ status: "paid" }).eq("id", body.id);
  return Response.json({ ok: true });
}
