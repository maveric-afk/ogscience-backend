import crypto from 'crypto';

const OTP_SECRET = process.env.OTP_SECRET || process.env.JWT_SECRET || 'dev-otp-secret';

export function generateSixDigitOtp() {
  const num = crypto.randomInt(100000, 1000000);
  return String(num);
}

export function hashOtp(email, otp) {
  return crypto
    .createHmac('sha256', OTP_SECRET)
    .update(`${email.trim().toLowerCase()}:${String(otp).trim()}`)
    .digest('hex');
}

export async function sendVerificationOtpEmail({ toEmail, fullName, otp }) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.EMAIL_FROM || 'OgScience <onboarding@resend.dev>';

  if (!apiKey) {
    console.log(`[DEV EMAIL OTP] To: ${toEmail} | OTP: ${otp}`);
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
      subject: `${otp} is your OgScience verification code`,
      html: `
        <div style="font-family: Arial, sans-serif; line-height: 1.6; color: #111; max-width: 480px;">
          <h2>Verify Your Email for OgScience</h2>
          <p>Hi ${fullName || 'Teacher'},</p>
          <p>Use the 6-digit verification code below to complete your account setup. It expires in <strong>10 minutes</strong>:</p>
          <div style="margin: 24px 0; padding: 16px 24px; background: #f4f6fa; border-radius: 12px; font-size: 28px; font-weight: 700; letter-spacing: 8px; text-align: center;">
            ${otp}
          </div>
          <p style="font-size: 13px; color: #555;">If you didn't request this code, you can ignore this email.</p>
        </div>
      `,
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Failed to send verification OTP: ${errText}`);
  }
}