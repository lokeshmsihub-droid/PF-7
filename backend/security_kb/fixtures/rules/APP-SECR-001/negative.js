// Negative: Secret retrieved from environment variable
const stripeKey = process.env.STRIPE_SECRET_KEY;
if (!stripeKey) throw new Error('Missing STRIPE_SECRET_KEY');
const stripeClient = require('stripe')(stripeKey);
