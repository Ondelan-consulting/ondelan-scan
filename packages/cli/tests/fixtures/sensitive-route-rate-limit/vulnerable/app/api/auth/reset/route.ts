export async function POST(req: Request) {
  const { email } = await req.json();
  await sendResetEmail(email);
  return Response.json({ ok: true });
}

async function sendResetEmail(_email: string) {
  return;
}
