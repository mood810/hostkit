import express from 'express';
import { getVersionInfo, readVersion } from './config.js';
import {
  corsMiddleware,
  createRequireAdmin,
  errorHandler,
  notFoundHandler,
} from './middleware/auth.js';
import { createAlertsAndSettingsRouter } from './routes/alertsAndSettings.js';
import { createAuthRouter } from './routes/auth.js';
import { createBackupsRouter } from './routes/backups.js';
import { createMaintenanceRouter } from './routes/maintenance.js';
import { createOperationsRouter } from './routes/operations.js';
import { createServersRouter } from './routes/servers.js';
import { createTerminalRouter } from './routes/terminal.js';

export function createApp(ctx) {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use(corsMiddleware(process.env.CORS_ORIGINS || ''));
  app.use(express.json({ limit: '1mb' }));

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', version: readVersion() });
  });

  const api = express.Router();
  api.get('/version', (_req, res) => {
    res.json(getVersionInfo());
  });

  const requireAdmin = createRequireAdmin(ctx);

  api.use(createAuthRouter(ctx, requireAdmin));
  api.use(createServersRouter(ctx, requireAdmin));
  api.use(createOperationsRouter(ctx, requireAdmin));
  api.use(createBackupsRouter(ctx, requireAdmin));
  api.use(createMaintenanceRouter(ctx, requireAdmin));
  api.use(createAlertsAndSettingsRouter(ctx, requireAdmin));
  api.use(createTerminalRouter(ctx, requireAdmin));

  app.use('/api/v1', api);
  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
