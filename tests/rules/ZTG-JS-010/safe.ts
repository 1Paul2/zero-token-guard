import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const signature = request.headers.get("stripe-signature")!;
  const event = stripe.webhooks.constructEvent(await request.text(), signature, SECRET);
  if (event.type === "checkout.session.completed") {
    await activatePlan(event.data.object.client_reference_id);
  }
  return Response.json({ received: true });
}
