export async function handleStripeWebhook(req: any, res: any, db: any) {
  const event = req.body;
  if (event.type === "checkout.session.completed" || event.type === "invoice.paid") {
    await db.subscriptions.update({ active: true });
  }
  res.json({ received: true });
}
