'use client';

export function BuyButton({ price }: { price: string }) {
  return <button onClick={() => fetch('/api/checkout', { method: 'POST', body: price })}>Buy</button>;
}
