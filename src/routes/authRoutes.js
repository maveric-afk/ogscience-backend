// src/routes/authRoutes.js
import { Router } from 'express';
import {
  register,
  login,
  refresh,
  logout,
  listSessions,
  revokeSession,
  forgotPassword,
  resetPassword
} from '../controllers/authController.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();

router.post('/register', register);
router.post('/login', login);
router.post('/refresh', refresh);
router.post('/logout', requireAuth, logout);
router.get('/sessions', requireAuth, listSessions);
router.delete('/sessions/:sessionId', requireAuth, revokeSession);
router.post('/forgot-password', forgotPassword);
router.post('/reset-password', resetPassword);

export default router;