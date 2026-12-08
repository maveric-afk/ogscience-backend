import crypto from 'crypto';
import Razorpay from 'razorpay';
import { pool } from '../db/pool.js';
import { env } from '../config/env.js';

const razorpay = new Razorpay({
  key_id: env.razorpayKeyId,
  key_secret: env.razorpayKeySecret,
});

async function activateSubscriptionForOrder(client, order) {
  const planRes = await client.query(
    `SELECT id, code, duration_days FROM plans WHERE id = $1`,
    [order.plan_id]
  );
  if (planRes.rowCount === 0) return;
  const plan = planRes.rows[0];

  // If user already has an active subscription expiring in the future, stack from expires_at; else start NOW()
  const existingSubRes = await client.query(
    `SELECT id, expires_at
     FROM subscriptions
     WHERE user_id = $1 AND status = 'active' AND expires_at > NOW()
     ORDER BY expires_at DESC
     LIMIT 1`,
    [order.user_id]
  );

  const baseDate =
    existingSubRes.rowCount > 0 ? new Date(existingSubRes.rows[0].expires_at) : new Date();
  const startsAt = existingSubRes.rowCount > 0 ? baseDate : new Date();
  const expiresAt = new Date(
    baseDate.getTime() + Number(plan.duration_days) * 24 * 60 * 60 * 1000
  );

  await client.query(
    `INSERT INTO subscriptions (user_id, plan_id, status, starts_at, expires_at)
     VALUES ($1, $2, 'active', $3, $4)`,
    [order.user_id, plan.id, startsAt, expiresAt]
  );
}

export async function createOrder(req, res, next) {
  try {
    const { planCode } = req.body;
    if (!planCode) {
      return res.status(400).json({ message: 'planCode is required.' });
    }

    const planRes = await pool.query(
      `SELECT id, code, name, amount_paise, duration_days
       FROM plans
       WHERE code = $1 AND is_active = TRUE`,
      [planCode]
    );

    if (planRes.rowCount === 0) {
      return res.status(404).json({ message: 'Subscription plan not found.' });
    }

    const plan = planRes.rows[0];
    const receipt = `ogs_${Date.now()}_${req.auth.userId.slice(0, 8)}`;

    const rpOrder = await razorpay.orders.create({
      amount: plan.amount_paise,
      currency: 'INR',
      receipt,
      notes: {
        userId: req.auth.userId,
        planCode: plan.code,
      },
    });

    await pool.query(
      `INSERT INTO payment_orders (user_id, plan_id, razorpay_order_id, amount_paise, currency, status)
       VALUES ($1, $2, $3, $4, 'INR', 'created')`,
      [req.auth.userId, plan.id, rpOrder.id, plan.amount_paise]
    );

    return res.status(201).json({
      orderId: rpOrder.id,
      amountPaise: plan.amount_paise,
      amountInr: plan.amount_paise / 100,
      currency: 'INR',
      keyId: env.razorpayKeyId,
      plan: {
        code: plan.code,
        name: plan.name,
        durationDays: plan.duration_days,
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function verifyPayment(req, res, next) {
  const client = await pool.connect();
  try {
    const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;

    if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
      return res.status(400).json({ message: 'Missing Razorpay verification fields.' });
    }

    const expectedSignature = crypto
      .createHmac('sha256', env.razorpayKeySecret)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest('hex');

    if (expectedSignature !== razorpay_signature) {
      return res.status(400).json({ message: 'Invalid payment signature.' });
    }

    await client.query('BEGIN');

    const orderRes = await client.query(
      `SELECT id, user_id, plan_id, status
       FROM payment_orders
       WHERE razorpay_order_id = $1 AND user_id = $2
       FOR UPDATE`,
      [razorpay_order_id, req.auth.userId]
    );

    if (orderRes.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ message: 'Payment order not found.' });
    }

    const order = orderRes.rows[0];

    // Idempotent check: don't grant subscription twice if webhook already processed it
    if (order.status !== 'paid') {
      await client.query(
        `UPDATE payment_orders
         SET status = 'paid',
             razorpay_payment_id = $1,
             razorpay_signature = $2,
             paid_at = NOW()
         WHERE id = $3`,
        [razorpay_payment_id, razorpay_signature, order.id]
      );

      await activateSubscriptionForOrder(client, order);
    }

    await client.query('COMMIT');

    return res.json({
      verified: true,
      message: 'Payment verified and subscription activated!',
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    next(err);
  } finally {
    client.release();
  }
}

export async function razorpayWebhook(req, res) {
  const client = await pool.connect();
  try {
    const signature = req.headers['x-razorpay-signature'];
    const rawBody = req.body; // Buffer from express.raw

    if (!signature || !Buffer.isBuffer(rawBody)) {
      return res.status(400).json({ message: 'Invalid webhook payload.' });
    }

    const expectedSig = crypto
      .createHmac('sha256', env.razorpayWebhookSecret)
      .update(rawBody)
      .digest('hex');

    if (expectedSig !== signature) {
      return res.status(401).json({ message: 'Invalid webhook signature.' });
    }

    const event = JSON.parse(rawBody.toString('utf8'));

    if (event.event === 'payment.captured') {
      const paymentEntity = event.payload?.payment?.entity;
      const rpOrderId = paymentEntity?.order_id;
      const rpPaymentId = paymentEntity?.id;

      if (rpOrderId) {
        await client.query('BEGIN');

        const orderRes = await client.query(
          `SELECT id, user_id, plan_id, status
           FROM payment_orders
           WHERE razorpay_order_id = $1
           FOR UPDATE`,
          [rpOrderId]
        );

        if (orderRes.rowCount > 0 && orderRes.rows[0].status !== 'paid') {
          const order = orderRes.rows[0];
          await client.query(
            `UPDATE payment_orders
             SET status = 'paid',
                 razorpay_payment_id = COALESCE($1, razorpay_payment_id),
                 paid_at = NOW()
             WHERE id = $2`,
            [rpPaymentId || null, order.id]
          );

          await activateSubscriptionForOrder(client, order);
        }

        await client.query('COMMIT');
      }
    }

    return res.json({ status: 'ok' });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Webhook error:', err);
    return res.status(500).json({ message: 'Webhook processing error.' });
  } finally {
    client.release();
  }
}