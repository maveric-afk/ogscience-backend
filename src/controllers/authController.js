import bcrypt from 'bcryptjs';
import { pool } from '../db/pool.js';
import { generateResetToken, hashResetToken, sendPasswordResetEmail } from '../utils/mailer.js';
import { env } from '../config/env.js';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { OAuth2Client } from 'google-auth-library';
import { generateSixDigitOtp, hashOtp, sendVerificationOtpEmail } from '../utils/otpMailer.js';
import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
  hashToken,
} from '../utils/tokens.js';

function getDeviceLabel(req) {
  const ua = req.headers['user-agent'] || 'Unknown Device';
  return ua.slice(0, 180);
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string') return forwarded.split(',')[0].trim();
  return req.ip || 'unknown';
}

export async function register(req, res, next) {
  const client = await pool.connect();
  try {
    const fullName = String(req.body?.fullName || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const schoolName = String(req.body?.schoolName || '').trim() || null;

    if (!fullName || !email || password.length < 8) {
      return res.status(400).json({
        message: 'Full name, valid email, and password (min. 8 characters) are required.',
      });
    }

    await client.query('BEGIN');

    // 1. Check if email already exists
    const existing = await client.query(
      'SELECT id FROM users WHERE LOWER(email) = $1 LIMIT 1',
      [email]
    );
    if (existing.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ message: 'An account with this email already exists.' });
    }

    // 2. Verify that an unexpired OTP exists for this email & consume it
    const otpCheck = await client.query(
      `SELECT id
       FROM email_otp_verifications
       WHERE LOWER(email) = $1
         AND consumed_at IS NULL
         AND expires_at > NOW()
       ORDER BY created_at DESC
       LIMIT 1
       FOR UPDATE`,
      [email]
    );

    if (otpCheck.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ message: 'Please verify your email with the 6-digit OTP first.' });
    }

    await client.query(
      'UPDATE email_otp_verifications SET consumed_at = NOW() WHERE id = $1',
      [otpCheck.rows[0].id]
    );

    // 3. Hash password and insert verified user
    const passwordHash = await bcrypt.hash(password, 12);
    const { rows } = await client.query(
      `INSERT INTO users (full_name, email, password_hash, school_name, email_verified)
       VALUES ($1, $2, $3, $4, TRUE)
       RETURNING id, full_name, email, school_name, role, email_verified, created_at`,
      [fullName, email, passwordHash, schoolName]
    );

    await client.query('COMMIT');

    return res.status(201).json({
      message: 'Account created successfully.',
      user: rows[0],
    });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
}

export async function login(req, res, next) {
  const client = await pool.connect();
  try {
    const { email, password, forceRevokeSessionId } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: 'Email and password are required.' });
    }

    const normalizedEmail = email.trim().toLowerCase();
    const userRes = await client.query(
      `SELECT id, full_name, email, password_hash, school_name, role, max_sessions
       FROM users WHERE email = $1`,
      [normalizedEmail]
    );

    if (userRes.rowCount === 0) {
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    const user = userRes.rows[0];
    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    await client.query('BEGIN');

    // Clean up expired sessions first
    await client.query(
      `UPDATE user_sessions SET is_active = FALSE
       WHERE user_id = $1 AND is_active = TRUE AND expires_at <= NOW()`,
      [user.id]
    );

    // Optional: user chose to sign out of one specific existing session during login
    if (forceRevokeSessionId) {
      await client.query(
        `UPDATE user_sessions SET is_active = FALSE
         WHERE id = $1 AND user_id = $2 AND is_active = TRUE`,
        [forceRevokeSessionId, user.id]
      );
    }

    const activeSessionsRes = await client.query(
      `SELECT id, device_label, ip_address, last_seen_at, created_at
       FROM user_sessions
       WHERE user_id = $1 AND is_active = TRUE AND expires_at > NOW()
       ORDER BY last_seen_at DESC`,
      [user.id]
    );

    if (activeSessionsRes.rows.length >= user.max_sessions) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        code: 'MAX_SESSIONS_REACHED',
        message: `Maximum ${user.max_sessions} active logins allowed per account. Sign out from another device to continue.`,
        maxSessions: user.max_sessions,
        activeSessions: activeSessionsRes.rows,
      });
    }

    const expiresAt = new Date(Date.now() + env.refreshTokenDays * 24 * 60 * 60 * 1000);
    const placeholderHash = 'pending';

    const sessionRes = await client.query(
      `INSERT INTO user_sessions (user_id, refresh_token_hash, device_label, ip_address, expires_at)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id`,
      [user.id, placeholderHash, getDeviceLabel(req), getClientIp(req), expiresAt]
    );

    const sessionId = sessionRes.rows[0].id;
    const accessToken = signAccessToken({ userId: user.id, sessionId, role: user.role });
    const refreshToken = signRefreshToken({ userId: user.id, sessionId });

    await client.query(
      `UPDATE user_sessions SET refresh_token_hash = $1 WHERE id = $2`,
      [hashToken(refreshToken), sessionId]
    );

    await client.query('COMMIT');

    return res.json({
      accessToken,
      refreshToken,
      sessionId,
      user: {
        id: user.id,
        fullName: user.full_name,
        email: user.email,
        schoolName: user.school_name,
        role: user.role,
        maxSessions: user.max_sessions,
      },
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    next(err);
  } finally {
    client.release();
  }
}

export async function refresh(req, res, next) {
  try {
    const { refreshToken } = req.body;
    if (!refreshToken) {
      return res.status(400).json({ message: 'Refresh token is required.' });
    }

    const decoded = verifyRefreshToken(refreshToken);
    const tokenHash = hashToken(refreshToken);

    const sessionRes = await pool.query(
      `SELECT s.id, s.user_id, s.is_active, s.expires_at, u.role
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = $1 AND s.refresh_token_hash = $2`,
      [decoded.sid, tokenHash]
    );

    if (sessionRes.rowCount === 0) {
      return res.status(401).json({ message: 'Invalid refresh token.' });
    }

    const session = sessionRes.rows[0];
    if (!session.is_active || new Date(session.expires_at) <= new Date()) {
      return res.status(401).json({ message: 'Session expired or logged out.' });
    }

    await pool.query(
      `UPDATE user_sessions SET last_seen_at = NOW() WHERE id = $1`,
      [session.id]
    );

    const accessToken = signAccessToken({
      userId: session.user_id,
      sessionId: session.id,
      role: session.role,
    });

    return res.json({ accessToken });
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired refresh token.' });
  }
}

export async function logout(req, res, next) {
  try {
    await pool.query(
      `UPDATE user_sessions SET is_active = FALSE WHERE id = $1 AND user_id = $2`,
      [req.auth.sessionId, req.auth.userId]
    );
    return res.json({ message: 'Logged out from current session.' });
  } catch (err) {
    next(err);
  }
}

export async function listSessions(req, res, next) {
  try {
    const { rows } = await pool.query(
      `SELECT id, device_label, ip_address, last_seen_at, created_at
       FROM user_sessions
       WHERE user_id = $1 AND is_active = TRUE AND expires_at > NOW()
       ORDER BY last_seen_at DESC`,
      [req.auth.userId]
    );

    return res.json({
      currentSessionId: req.auth.sessionId,
      sessions: rows,
    });
  } catch (err) {
    next(err);
  }
}

export async function revokeSession(req, res, next) {
  try {
    const { sessionId } = req.params;
    const result = await pool.query(
      `UPDATE user_sessions SET is_active = FALSE
       WHERE id = $1 AND user_id = $2`,
      [sessionId, req.auth.userId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ message: 'Session not found.' });
    }

    return res.json({ message: 'Session revoked.' });
  } catch (err) {
    next(err);
  }
}


export async function forgotPassword(req, res, next) {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!email) {
      return res.status(400).json({ message: 'Email is required.' });
    }

    // Always return a generic message so attackers cannot enumerate registered emails
    const genericMsg = {
      message: 'If an account with that email exists, a password reset link has been sent.',
    };

    const { rows } = await pool.query(
      'SELECT id, full_name, email FROM users WHERE LOWER(email) = $1 LIMIT 1',
      [email]
    );

    if (rows.length === 0) {
      return res.json(genericMsg);
    }

    const user = rows[0];
    const { rawToken, tokenHash } = generateResetToken();
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000); // 15 minutes

    await pool.query(
      `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, tokenHash, expiresAt]
    );

    const baseUrl = process.env.APP_BASE_URL || 'http://localhost:5173';
    const resetUrl = `${baseUrl}/reset-password?token=${encodeURIComponent(rawToken)}`;

    await sendPasswordResetEmail({
      toEmail: user.email,
      fullName: user.full_name,
      resetUrl,
    });

    return res.json(genericMsg);
  } catch (err) {
    next(err);
  }
}

export async function resetPassword(req, res, next) {
  const client = await pool.connect();
  try {
    const token = String(req.body?.token || '').trim();
    const newPassword = String(req.body?.password || '');

    if (!token || newPassword.length < 8) {
      return res.status(400).json({
        message: 'Valid reset token and a new password (min. 8 characters) are required.',
      });
    }

    const tokenHash = hashResetToken(token);

    await client.query('BEGIN');

    const { rows } = await client.query(
      `SELECT id, user_id
       FROM password_reset_tokens
       WHERE token_hash = $1
         AND used_at IS NULL
         AND expires_at > NOW()
       FOR UPDATE`,
      [tokenHash]
    );

    if (rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(400).json({ message: 'Reset link is invalid or has expired.' });
    }

    const resetRow = rows[0];
    const passwordHash = await bcrypt.hash(newPassword, 12);

    await client.query('UPDATE users SET password_hash = $1 WHERE id = $2', [
      passwordHash,
      resetRow.user_id,
    ]);

    await client.query('UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1', [
      resetRow.id,
    ]);

    // Revoke existing sessions so old stolen tokens cannot stay active after a password reset
    await client.query('DELETE FROM user_sessions WHERE user_id = $1', [resetRow.user_id]);

    await client.query('COMMIT');

    return res.json({ message: 'Password updated successfully. Please sign in with your new password.' });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
}

function timingSafeEqualHex(a, b) {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function sendRegistrationOtp(req, res, next) {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const fullName = String(req.body?.fullName || '').trim();

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ message: 'Please enter a valid email address.' });
    }

    const existing = await pool.query(
      'SELECT id FROM users WHERE LOWER(email) = $1 LIMIT 1',
      [email]
    );
    if (existing.rows.length > 0) {
      return res.status(409).json({ message: 'An account with this email already exists. Please sign in.' });
    }

    await pool.query(
      `UPDATE email_otp_verifications
       SET consumed_at = NOW()
       WHERE LOWER(email) = $1 AND consumed_at IS NULL`,
      [email]
    );

    const otp = generateSixDigitOtp();
    const otpHash = hashOtp(email, otp);
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    await pool.query(
      `INSERT INTO email_otp_verifications (email, otp_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [email, otpHash, expiresAt]
    );

    await sendVerificationOtpEmail({ toEmail: email, fullName, otp });

    return res.json({
      message: '6-digit verification code sent to your email.',
      expiresInSeconds: 600,
    });
  } catch (err) {
    next(err);
  }
}

export async function verifyRegistrationOtp(req, res, next) {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const otp = String(req.body?.otp || '').trim();

    if (!email || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ message: 'Enter a valid 6-digit OTP code.' });
    }

    const { rows } = await pool.query(
      `SELECT id, otp_hash, attempts, expires_at
       FROM email_otp_verifications
       WHERE LOWER(email) = $1
         AND consumed_at IS NULL
       ORDER BY created_at DESC
       LIMIT 1`,
      [email]
    );

    if (rows.length === 0) {
      return res.status(400).json({ message: 'No active OTP found. Please request a new code.' });
    }

    const record = rows[0];

    if (new Date(record.expires_at) <= new Date()) {
      return res.status(400).json({ message: 'OTP has expired. Please request a new code.' });
    }

    if (record.attempts >= 5) {
      return res.status(429).json({ message: 'Too many invalid OTP attempts. Request a new code.' });
    }

    const expectedHash = hashOtp(email, otp);
    const valid = timingSafeEqualHex(record.otp_hash, expectedHash);

    if (!valid) {
      await pool.query(
        'UPDATE email_otp_verifications SET attempts = attempts + 1 WHERE id = $1',
        [record.id]
      );
      return res.status(400).json({ message: 'Invalid OTP code. Please try again.' });
    }

    return res.json({
      verified: true,
      message: 'Email verified successfully.',
    });
  } catch (err) {
    next(err);
  }
}

const googleClient = new OAuth2Client(env.googleClientId);

async function verifyGoogleIdToken(credential) {
  if (!env.googleClientId) {
    throw new Error('GOOGLE_CLIENT_ID is not configured on the backend.');
  }

  const ticket = await googleClient.verifyIdToken({
    idToken: credential,
    audience: env.googleClientId,
  });

  const payload = ticket.getPayload();
  if (!payload || !payload.email || payload.email_verified === false) {
    throw new Error('Google account email is missing or not verified.');
  }

  return {
    googleSub: String(payload.sub),
    email: payload.email.trim().toLowerCase(),
    fullName: String(payload.name || payload.email.split('@')[0]).trim(),
  };
}

export async function googleAuth(req, res, next) {
  const client = await pool.connect();
  try {
    const credential = String(req.body?.credential || '').trim();
    const forceRevokeSessionId = req.body?.forceRevokeSessionId || null;

    if (!credential) {
      return res.status(400).json({ message: 'Google credential token is required.' });
    }

    let googleUser;
    try {
      googleUser = await verifyGoogleIdToken(credential);
    } catch {
      return res.status(401).json({ message: 'Invalid or expired Google Sign-In token.' });
    }

    await client.query('BEGIN');

    // 1. Find existing user by google_sub or case-insensitive email
    let { rows } = await client.query(
      `SELECT id, full_name, email, school_name, role, max_sessions, email_verified, google_sub
       FROM users
       WHERE google_sub = $1 OR LOWER(email) = $2
       LIMIT 1
       FOR UPDATE`,
      [googleUser.googleSub, googleUser.email]
    );

    let user;
    if (rows.length === 0) {
      const inserted = await client.query(
        `INSERT INTO users (full_name, email, password_hash, school_name, email_verified, google_sub)
         VALUES ($1, $2, NULL, NULL, TRUE, $3)
         RETURNING id, full_name, email, school_name, role, max_sessions, email_verified, google_sub`,
        [googleUser.fullName, googleUser.email, googleUser.googleSub]
      );
      user = inserted.rows[0];
    } else {
      user = rows[0];
      if (!user.google_sub || !user.email_verified) {
        const updated = await client.query(
          `UPDATE users
           SET google_sub = COALESCE(google_sub, $1),
               email_verified = TRUE
           WHERE id = $2
           RETURNING id, full_name, email, school_name, role, max_sessions, email_verified, google_sub`,
          [googleUser.googleSub, user.id]
        );
        user = updated.rows[0];
      }
    }

    // 2. Clean up expired sessions & enforce 2-device concurrent login limit
    await client.query(
      `UPDATE user_sessions SET is_active = FALSE
       WHERE user_id = $1 AND is_active = TRUE AND expires_at <= NOW()`,
      [user.id]
    );

    if (forceRevokeSessionId) {
      await client.query(
        `UPDATE user_sessions SET is_active = FALSE
         WHERE id = $1 AND user_id = $2 AND is_active = TRUE`,
        [forceRevokeSessionId, user.id]
      );
    }

    const activeSessionsRes = await client.query(
      `SELECT id, device_label, ip_address, last_seen_at, created_at
       FROM user_sessions
       WHERE user_id = $1 AND is_active = TRUE AND expires_at > NOW()
       ORDER BY last_seen_at DESC`,
      [user.id]
    );

    if (activeSessionsRes.rows.length >= user.max_sessions) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        code: 'MAX_SESSIONS_REACHED',
        message: `Maximum ${user.max_sessions} active logins allowed per account. Sign out from another device to continue.`,
        maxSessions: user.max_sessions,
        activeSessions: activeSessionsRes.rows,
      });
    }

    // 3. Create session & issue JWTs identically to login()
    const expiresAt = new Date(Date.now() + env.refreshTokenDays * 24 * 60 * 60 * 1000);

    const sessionRes = await client.query(
      `INSERT INTO user_sessions (user_id, refresh_token_hash, device_label, ip_address, expires_at)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id`,
      [user.id, 'pending', getDeviceLabel(req), getClientIp(req), expiresAt]
    );

    const sessionId = sessionRes.rows[0].id;
    const accessToken = signAccessToken({ userId: user.id, sessionId, role: user.role });
    const refreshToken = signRefreshToken({ userId: user.id, sessionId });

    await client.query(
      `UPDATE user_sessions SET refresh_token_hash = $1 WHERE id = $2`,
      [hashToken(refreshToken), sessionId]
    );

    await client.query('COMMIT');

    return res.json({
      accessToken,
      refreshToken,
      sessionId,
      user: {
        id: user.id,
        fullName: user.full_name,
        email: user.email,
        schoolName: user.school_name,
        role: user.role,
        maxSessions: user.max_sessions,
      },
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    next(err);
  } finally {
    client.release();
  }
}