const SERVICE_ROLE = process.env.SUPABASE_SERVICE_ROLE_KEY;
export async function load(req: { json: () => Promise<{ user_id: string }> }) {
  const { user_id } = await req.json();
  return fetch("https://x.supabase.co/rest/v1/profiles?id=eq." + user_id, {
    headers: { apikey: SERVICE_ROLE!, Authorization: "Bearer " + SERVICE_ROLE },
  });
}
