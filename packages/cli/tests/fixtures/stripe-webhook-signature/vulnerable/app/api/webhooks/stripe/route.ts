import { NextRequest, NextResponse } from "next/server";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: NextRequest) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    console.log("paid", event.data.object.id, stripe);
  }
  return NextResponse.json({ received: true });
}
