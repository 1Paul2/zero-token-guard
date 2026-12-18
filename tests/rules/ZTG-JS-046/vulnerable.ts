export async function POST(request: Request) {
  const event = JSON.parse(await request.text());
  if (event.type === "checkout.session.completed") {
    await activatePlan(event.data.object.client_reference_id);
  }
  return Response.json({ received: true });
}
