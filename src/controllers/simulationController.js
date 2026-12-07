import fs from 'fs/promises';
import path from 'path';
import { fileURLToPath } from 'url';
import { pool } from '../db/pool.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SIMS_ROOT = path.resolve(__dirname, '../../simulations_storage');

async function getActiveSubscription(userId) {
  if (!userId) return null;

  const { rows } = await pool.query(
    `SELECT s.id, s.status, s.starts_at, s.expires_at, p.code AS plan_code, p.name AS plan_name
     FROM subscriptions s
     JOIN plans p ON p.id = s.plan_id
     WHERE s.user_id = $1
       AND s.status = 'active'
       AND s.expires_at > NOW()
     ORDER BY s.expires_at DESC
     LIMIT 1`,
    [userId]
  );

  return rows[0] || null;
}

export async function listPlans(req, res, next) {
  try {
    const plansRes = await pool.query(
      `SELECT id, code, name, amount_paise, duration_days
       FROM plans
       WHERE is_active = TRUE
       ORDER BY amount_paise ASC`
    );

    const activeSubscription = await getActiveSubscription(req.auth?.userId);

    return res.json({
      plans: plansRes.rows.map((p) => ({
        id: p.id,
        code: p.code,
        name: p.name,
        amountInr: p.amount_paise / 100,
        amountPaise: p.amount_paise,
        durationDays: p.duration_days,
      })),
      activeSubscription,
    });
  } catch (err) {
    next(err);
  }
}

export async function listSimulations(req, res, next) {
  try {
    const activeSubscription = await getActiveSubscription(req.auth?.userId);
    const hasFullAccess = Boolean(activeSubscription);

    const { rows } = await pool.query(
      `SELECT id, slug, title, subject, topic, cover_image, is_free_preview, sort_order
       FROM simulations
       ORDER BY sort_order ASC, created_at ASC`
    );

    const simulations = rows.map((sim) => ({
      id: sim.id,
      slug: sim.slug,
      title: sim.title,
      subject: sim.subject,
      topic: sim.topic,
      coverImage: sim.cover_image,
      isFreePreview: sim.is_free_preview,
      isUnlocked: sim.is_free_preview || hasFullAccess,
    }));

    return res.json({
      hasFullAccess,
      activeSubscription,
      simulations,
    });
  } catch (err) {
    next(err);
  }
}

export async function getSimulationContent(req, res, next) {
  try {
    const { slug } = req.params;

    const simRes = await pool.query(
      `SELECT id, slug, title, subject, storage_key, is_free_preview
       FROM simulations
       WHERE slug = $1`,
      [slug]
    );

    if (simRes.rowCount === 0) {
      return res.status(404).json({ message: 'Simulation not found.' });
    }

    const sim = simRes.rows[0];
    const activeSubscription = await getActiveSubscription(req.auth?.userId);
    const isAllowed = sim.is_free_preview || Boolean(activeSubscription);

    if (!isAllowed) {
      return res.status(403).json({
        code: 'SUBSCRIPTION_REQUIRED',
        message: 'Upgrade to the Monthly (₹1,000) or Annual (₹10,000) Teacher Pass to unlock this simulation.',
      });
    }

    const resolvedPath = path.resolve(SIMS_ROOT, sim.storage_key);
    if (!resolvedPath.startsWith(SIMS_ROOT + path.sep)) {
      return res.status(400).json({ message: 'Invalid simulation storage path.' });
    }

    const html = await fs.readFile(resolvedPath, 'utf-8');

    return res.json({
      slug: sim.slug,
      title: sim.title,
      subject: sim.subject,
      html,
    });
  } catch (err) {
    if (err.code === 'ENOENT') {
      return res.status(404).json({ message: 'Simulation file missing on server.' });
    }
    next(err);
  }
}