import { NextRequest, NextResponse } from "next/server";
import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: NextRequest) {
  const signature = req.headers.get("stripe-signature");
  const rawBody = await req.text();
  const event = stripe.webhooks.constructEvent(rawBody, signature!, process.env.STRIPE_WEBHOOK_SECRET!);
  await db.from("stripe_events").insert({ event_id: event.id, event_type: event.type });
  return NextResponse.json({ received: true });
}
const db = { from: () => ({ insert: async () => ({}) }) };
