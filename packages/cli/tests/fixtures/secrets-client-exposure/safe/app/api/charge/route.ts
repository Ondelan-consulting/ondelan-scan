import Stripe from "stripe";
const stripe = new Stripe("sk_test_FAKE0000000000000000000000000000");
const service = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUiLCJyZWYiOiJmYWtlcHJvaiJ9.FAKESIGNATURE";
export async function POST() {
  return Response.json({ ok: true, service: service.slice(0, 4) });
}
