import { pool } from '../db/pool.js';
import { verifyAccessToken } from '../utils/tokens.js';

export async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ message: 'Authentication required.' });
    }

    const token = authHeader.split(' ')[1];
    const decoded = verifyAccessToken(token);

    const sessionRes = await pool.query(
      `SELECT id, user_id, is_active, expires_at
       FROM user_sessions
       WHERE id = $1 AND user_id = $2`,
      [decoded.sid, decoded.sub]
    );

    if (sessionRes.rowCount === 0) {
      return res.status(401).json({ message: 'Session invalid.' });
    }

    const session = sessionRes.rows[0];
    if (!session.is_active || new Date(session.expires_at) <= new Date()) {
      return res.status(401).json({
        code: 'SESSION_REVOKED',
        message: 'This login session is no longer active. Please log in again.',
      });
    }

    req.auth = {
      userId: decoded.sub,
      sessionId: decoded.sid,
      role: decoded.role,
    };

    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired access token.' });
  }
}

// Append this to src/middleware/auth.js
export async function optionalAuth(req, _res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      req.auth = null;
      return next();
    }

    const token = authHeader.split(' ')[1];
    const decoded = verifyAccessToken(token);

    const sessionRes = await pool.query(
      `SELECT id, user_id, is_active, expires_at
       FROM user_sessions
       WHERE id = $1 AND user_id = $2`,
      [decoded.sid, decoded.sub]
    );

    if (
      sessionRes.rowCount > 0 &&
      sessionRes.rows[0].is_active &&
      new Date(sessionRes.rows[0].expires_at) > new Date()
    ) {
      req.auth = {
        userId: decoded.sub,
        sessionId: decoded.sid,
        role: decoded.role,
      };
    } else {
      req.auth = null;
    }
    return next();
  } catch {
    req.auth = null;
    return next();
  }
}