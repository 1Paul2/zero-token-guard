'use client';

import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export function BuyButton({ price }: { price: string }) {
  return <button onClick={() => stripe.checkout.sessions.create({ line_items: [{ price }] })}>Buy</button>;
}
