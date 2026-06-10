import { NextResponse } from "next/server";
import Stripe from "stripe";
import { prisma } from "@/lib/prisma";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// Inbound webhook — authenticated by Stripe signature verification,
// not by a user session.
export async function POST(req: Request) {
  const signature = req.headers.get("stripe-signature")!;
  const payload = await req.text();
  const event = stripe.webhooks.constructEvent(
    payload,
    signature,
    process.env.STRIPE_WEBHOOK_SECRET!,
  );

  if (event.type === "payment_intent.succeeded") {
    const intent = event.data.object as Stripe.PaymentIntent;
    await prisma.order.update({
      where: { id: intent.metadata.orderId },
      data: { status: "PAID" },
    });
  }
  return NextResponse.json({ received: true });
}
