import express from 'express';
import cors from 'cors';
import { config } from './config';
import { login, changePassword, verifyToken, listTesters } from './auth.controller';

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

app.listen(config.port, () => {
  console.log(`====================================================`);
  console.log(` [VM 1] AD Proxy Auth Service running on port ${config.port}`);
  console.log(` Active Directory DC: ${config.ldap.url}`);
  console.log(` Auth Mode: STRICT LDAP ONLY (AD Groups RBAC)`);
  console.log(`====================================================`);
});

