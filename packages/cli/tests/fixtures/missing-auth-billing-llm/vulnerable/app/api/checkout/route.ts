import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST() {
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: "price_FAKE", quantity: 1 }],
    success_url: "https://example.com",
  });
  return Response.json({ url: session.url });
}
