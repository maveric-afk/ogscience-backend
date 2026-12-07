// src/routes/index.js
import { Router } from 'express';
import authRoutes from './authRoutes.js';

const router = Router();

router.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'ogscience-api' });
});

router.use('/auth', authRoutes);

export default router;