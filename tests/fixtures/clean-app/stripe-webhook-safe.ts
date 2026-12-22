export async function handleStripeWebhook(req: any, res: any, stripe: any) {
  const sig = req.headers["stripe-signature"];
  const event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);
  if (event.type === "checkout.session.completed") {
    console.log("Checkout completed");
  }
  res.json({ received: true });
}
