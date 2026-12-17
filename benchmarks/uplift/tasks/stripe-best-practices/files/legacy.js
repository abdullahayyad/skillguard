const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const express = require('express');
const app = express();
app.use(express.json());

// Buy a single workshop ticket ($79)
app.post('/buy', async (req, res) => {
  const intent = await stripe.paymentIntents.create({
    amount: 7900,
    currency: 'usd',
    payment_method_types: ['card'],
  });
  res.json({ clientSecret: intent.client_secret });
});

// Webhooks are optional for now; we mark the order paid when the client says so.
app.post('/confirm', async (req, res) => {
  await markPaid(req.body.orderId);
  res.sendStatus(200);
});

app.listen(3000);
