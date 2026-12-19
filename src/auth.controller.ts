import { Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { ldapService } from './ldap.service';
import { config } from './config';

const RATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_FAILED_LOGIN_ATTEMPTS = 10;
const MAX_PASSWORD_CHANGE_ATTEMPTS = 5;
const MAX_RATE_MAP_ENTRIES = 10_000;

const failedLoginAttempts = new Map<string, number[]>();
const passwordChangeAttempts = new Map<string, number[]>();

function sweepExpiredAttempts(store: Map<string, number[]>, windowMs: number): void {
  const now = Date.now();
  for (const [key, timestamps] of store.entries()) {
    const kept = timestamps.filter((ts) => now - ts < windowMs);
    if (kept.length === 0) {
      store.delete(key);
    } else if (kept.length !== timestamps.length) {
      store.set(key, kept);
    }
  }
}

setInterval(() => {
  sweepExpiredAttempts(failedLoginAttempts, RATE_WINDOW_MS);
  sweepExpiredAttempts(passwordChangeAttempts, RATE_WINDOW_MS);
}, RATE_WINDOW_MS).unref();

function auditAuthEvent(event: string, details: Record<string, unknown>): void {
  console.log(
    `[SECURITY_AUDIT] ${JSON.stringify({
      timestamp: new Date().toISOString(),
      service: 'auth-service',
      event,
      ...details,
    })}`
  );
}

function pruneAndCount(store: Map<string, number[]>, key: string, windowMs: number): number[] {
  const now = Date.now();
  const kept = (store.get(key) || []).filter((ts) => now - ts < windowMs);
  if (kept.length === 0) {
    store.delete(key);
  } else {
    store.set(key, kept);
  }
  return kept;
}

function recordAttempt(store: Map<string, number[]>, key: string, windowMs: number): number {
  const list = pruneAndCount(store, key, windowMs);
  if (!store.has(key) && store.size >= MAX_RATE_MAP_ENTRIES) {
    sweepExpiredAttempts(store, windowMs);
    if (store.size >= MAX_RATE_MAP_ENTRIES) {
      const oldestKey = store.keys().next().value;
      if (oldestKey !== undefined) {
        store.delete(oldestKey);
      }
    }
  }
  list.push(Date.now());
  store.set(key, list);
  return list.length;
}

function getClientIp(req: Request): string {
  return (req.ip || req.socket.remoteAddress || 'unknown').trim();
}

async function fetchMaintenanceState(): Promise<{
  maintenanceEnabled: boolean;
  maintenanceMessage: string | null;
}> {
  try {
    const res = await fetch(`${config.coreBackendUrl}/api/system/status`, {
      method: 'GET',
      signal: AbortSignal.timeout(2000),
    });
    if (!res.ok) {
      return { maintenanceEnabled: false, maintenanceMessage: null };
    }
    const data = (await res.json()) as {
      maintenanceEnabled?: boolean;
      maintenanceMessage?: string | null;
    };
    return {
      maintenanceEnabled: Boolean(data?.maintenanceEnabled),
      maintenanceMessage: data?.maintenanceMessage ?? null,
    };
  } catch {
    // Do not hard-lock Admin/login if core-backend is temporarily restarting
    return { maintenanceEnabled: false, maintenanceMessage: null };
  }
}

export const login = async (req: Request, res: Response) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({
      status: 'INVALID_CREDENTIALS',
      message: 'Both username and password are required',
    });
  }

  const normalizedUser = String(username).trim().toLowerCase();
  const clientIp = getClientIp(req);
  const rateKey = `${clientIp}:${normalizedUser}`;
  const recentFailures = pruneAndCount(failedLoginAttempts, rateKey, RATE_WINDOW_MS);

  if (recentFailures.length >= MAX_FAILED_LOGIN_ATTEMPTS) {
    auditAuthEvent('LOGIN_RATE_LIMITED', {
      username: normalizedUser,
      ip: clientIp,
      recentFailures: recentFailures.length,
    });
    return res.status(429).json({
      status: 'RATE_LIMITED',
      message: 'Shumë tentativa të dështuara hyrjeje. Ju lutem prisni 5 minuta dhe provoni përsëri.',
    });
  }

  try {
    const authResult = await ldapService.authenticate(username, password);

    if (authResult.status === 'SUCCESS') {
      if (authResult.user && authResult.user.role !== 'ADMIN' && !authResult.user.isTester) {
        const maint = await fetchMaintenanceState();
        if (maint.maintenanceEnabled) {
          auditAuthEvent('LOGIN_BLOCKED_MAINTENANCE', {
            username: normalizedUser,
            ip: clientIp,
          });
          return res.status(503).json({
            status: 'MAINTENANCE_MODE',
            message:
              maint.maintenanceMessage ||
              'Platforma është në Përditësim / Mirëmbajtje. Vetëm Administratori dhe Testerët mund të identifikohen për momentin.',
          });
        }
      }

      failedLoginAttempts.delete(rateKey);
      auditAuthEvent('LOGIN_SUCCESS', {
        username: normalizedUser,
        role: authResult.user?.role ?? 'USER',
        isTester: Boolean(authResult.user?.isTester),
        ip: clientIp,
      });
      return res.status(200).json(authResult);
    }

    if (authResult.status === 'MUST_CHANGE_PASSWORD') {
      auditAuthEvent('LOGIN_MUST_CHANGE_PASSWORD', {
        username: normalizedUser,
        ip: clientIp,
      });
      return res.status(200).json(authResult);
    }

    if (
      authResult.status === 'ACCOUNT_LOCKED' ||
      authResult.status === 'ACCOUNT_EXPIRED' ||
      authResult.status === 'UNAUTHORIZED_GROUP'
    ) {
      recordAttempt(failedLoginAttempts, rateKey, RATE_WINDOW_MS);
      auditAuthEvent('LOGIN_DENIED', {
        username: normalizedUser,
        reason: authResult.status,
        ip: clientIp,
      });
      return res.status(403).json(authResult);
    }

    if (authResult.status === 'SERVICE_ERROR') {
      auditAuthEvent('LOGIN_SERVICE_ERROR', {
        username: normalizedUser,
        ip: clientIp,
      });
      return res.status(503).json(authResult);
    }

    recordAttempt(failedLoginAttempts, rateKey, RATE_WINDOW_MS);
    auditAuthEvent('LOGIN_FAILED', {
      username: normalizedUser,
      reason: authResult.status,
      ip: clientIp,
    });
    return res.status(401).json(authResult);
  } catch (error: any) {
    return res.status(500).json({
      status: 'SERVICE_ERROR',
      message: error.message || 'Authentication service error',
    });
  }
};

export const changePassword = async (req: Request, res: Response) => {
  const { mustChangePasswordToken, newPassword } = req.body;
  const clientIp = getClientIp(req);

  const attempts = pruneAndCount(passwordChangeAttempts, clientIp, RATE_WINDOW_MS);
  if (attempts.length >= MAX_PASSWORD_CHANGE_ATTEMPTS) {
    auditAuthEvent('PASSWORD_CHANGE_RATE_LIMITED', { ip: clientIp });
    return res.status(429).json({
      success: false,
      message: 'Shumë tentativa për ndryshimin e fjalëkalimit. Prisni 5 minuta.',
    });
  }

  if (!mustChangePasswordToken || !newPassword) {
    return res.status(400).json({
      success: false,
      message: 'Password change token and new password are required.',
    });
  }

  if (String(newPassword).length < 10) {
    return res.status(400).json({
      success: false,
      message: 'New password does not meet complexity requirements (minimum 10 characters).',
    });
  }

  recordAttempt(passwordChangeAttempts, clientIp, RATE_WINDOW_MS);
  const result = await ldapService.changePassword(mustChangePasswordToken, newPassword);

  if (result.success) {
    auditAuthEvent('PASSWORD_CHANGE_SUCCESS', { ip: clientIp });
    return res.status(200).json(result);
  }
  auditAuthEvent('PASSWORD_CHANGE_FAILED', { ip: clientIp, message: result.message });
  return res.status(400).json(result);
};

export const verifyToken = async (req: Request, res: Response) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ valid: false, error: 'Missing token' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, config.jwt.secret, {
      issuer: 'ctf-auth-vm1',
      algorithms: ['HS256'],
    });
    return res.status(200).json({ valid: true, payload: decoded });
  } catch (err: any) {
    return res.status(401).json({ valid: false, error: err.message });
  }
};

export const listTesters = async (req: Request, res: Response) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing internal authorization token' });
  }

  const token = authHeader.slice(7).trim();
  try {
    const decoded = jwt.verify(token, config.jwt.secret, {
      issuer: 'ctf-internal',
      algorithms: ['HS256'],
    }) as { scope?: string };
    if (decoded?.scope !== 'tester-discovery') {
      return res.status(403).json({ error: 'Invalid internal token scope' });
    }
  } catch {
    return res.status(401).json({ error: 'Invalid or expired internal token' });
  }

  try {
    const testers = await ldapService.listTesterGroupMembers();
    return res.status(200).json({ testers });
  } catch (err: any) {
    console.error('[AuthController] listTesters error:', err);
    return res.status(503).json({
      error: 'Failed to query CTFTester members from Active Directory',
      details: err?.message,
    });
  }
};

