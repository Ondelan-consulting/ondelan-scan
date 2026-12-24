import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST() {
  const user = await getUser();
  if (!user) return new Response("unauthorized", { status: 401 });
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    client_reference_id: user.id,
    line_items: [{ price: "price_FAKE", quantity: 1 }],
    success_url: "https://example.com",
  });
  return Response.json({ url: session.url });
}
async function getUser() { return { id: "u1" }; }
