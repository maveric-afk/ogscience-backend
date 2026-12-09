// src/routes/authRoutes.js
import { Router } from 'express';
import {
  register,
  login,
  googleAuth,
  refresh,
  logout,
  listSessions,
  revokeSession,
  forgotPassword,
  resetPassword,
  sendRegistrationOtp,
  verifyRegistrationOtp,
} from '../controllers/authController.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();

router.post('/register', register);
router.post('/login', login);
router.post('/google', googleAuth);
router.post('/refresh', refresh);
router.post('/logout', requireAuth, logout);
router.get('/sessions', requireAuth, listSessions);
router.delete('/sessions/:sessionId', requireAuth, revokeSession);
router.post('/forgot-password', forgotPassword);
router.post('/reset-password', resetPassword);
router.post('/send-otp', sendRegistrationOtp);
router.post('/verify-otp', verifyRegistrationOtp);

export default router;