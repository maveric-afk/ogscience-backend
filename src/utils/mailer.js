import crypto from 'crypto';
import { env } from '../config/env.js';

export function generateResetToken() {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  return { rawToken, tokenHash };
}

export function hashResetToken(rawToken) {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export async function sendPasswordResetEmail({ toEmail, fullName, resetUrl }) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.EMAIL_FROM || 'OgScience <onboarding@resend.dev>';

  if (!apiKey) {
    console.log(`[DEV PASSWORD RESET] To: ${toEmail} | Link: ${resetUrl}`);
    return;
  }

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      from,
      to: [toEmail],
      subject: 'Reset your OgScience password',
      html: `
        <div style="font-family: Arial, sans-serif; line-height: 1.6; color: #111;">
          <h2>Reset Your OgScience Password</h2>
          <p>Hi ${fullName || 'Teacher'},</p>
          <p>We received a request to reset your password. Click the button below within <strong>15 minutes</strong>:</p>
          <p style="margin: 24px 0;">
            <a href="${resetUrl}" style="background:#080808;color:#fff;padding:12px 22px;border-radius:999px;text-decoration:none;font-weight:bold;">
              Reset Password
            </a>
          </p>
          <p>If you didn't request this, you can safely ignore this email.</p>
        </div>
      `,
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to send reset email: ${errText}`);
  }
}