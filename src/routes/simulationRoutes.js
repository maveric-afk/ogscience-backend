import { Router } from 'express';
import {
  listPlans,
  listSimulations,
  getSimulationContent,
} from '../controllers/simulationController.js';
import { requireAuth, optionalAuth } from '../middleware/auth.js';

const router = Router();

router.get('/plans', optionalAuth, listPlans);
router.get('/simulations', optionalAuth, listSimulations);
router.get('/simulations/:slug/content', requireAuth, getSimulationContent);

export default router;