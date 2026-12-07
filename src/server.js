// src/server.js
import app from './app.js';
import { env } from './config/env.js';
import { pool } from './db/pool.js';

async function start() {
  await pool.query('SELECT 1');
  app.listen(env.port, () => {
    console.log(`OG Science API running on http://localhost:${env.port}`);
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});