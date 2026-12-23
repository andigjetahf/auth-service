import express from 'express';
import cors from 'cors';
import { config } from './config';
import { login, changePassword, verifyToken, listTesters } from './auth.controller';
import { disconnectRedis, getRedisClient } from './lib/redis';

const app = express();
app.set('trust proxy', 1);

app.use(
  cors({
    origin: config.corsOrigins,
    credentials: true,
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);
app.use(express.json());

// Health check
app.get('/health', (req, res) => {
  res.json({
    service: 'auth-service',
    role: 'VM 1: AD LDAP Proxy',
    status: 'healthy',
    timestamp: new Date().toISOString(),
  });
});

// Authentication endpoints
app.post('/api/auth/login', login);
app.post('/api/auth/change-password', changePassword);
app.get('/api/auth/verify', verifyToken);
app.get('/api/auth/internal/testers', listTesters);

app.use(
  (
    err: any,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction
  ) => {
    console.error('[AuthService] Unhandled error:', err);
    const rawStatus = Number(err?.status ?? err?.statusCode);
    const status = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus < 600 ? rawStatus : 503;
    res.status(status).json({
      status: 'SERVICE_ERROR',
      message: err instanceof Error ? err.message : 'Authentication service error',
    });
  }
);

getRedisClient();

const server = app.listen(config.port, () => {
  console.log(`====================================================`);
  console.log(` [VM 1] AD Proxy Auth Service running on port ${config.port}`);
  console.log(` Active Directory DC: ${config.ldap.url}`);
  console.log(` Auth Mode: STRICT LDAP ONLY (AD Groups RBAC)`);
  console.log(`====================================================`);
});

const shutdown = (signal: string): void => {
  console.log(`[AuthService] Received ${signal}. Shutting down cleanly...`);
  server.close(async () => {
    await disconnectRedis().catch(() => null);
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

