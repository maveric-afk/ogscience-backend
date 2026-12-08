import { Router } from 'express';
import authRoutes from './authRoutes.js';
import simulationRoutes from './simulationRoutes.js';
import paymentRoutes from './paymentRoutes.js';
const router = Router();

router.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'ogscience-api' });
});

router.use('/auth', authRoutes);
router.use('/', simulationRoutes);
router.use('/payments', paymentRoutes);

export default router;