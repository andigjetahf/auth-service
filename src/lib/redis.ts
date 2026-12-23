import { randomBytes } from 'node:crypto';
import Redis from 'ioredis';
import { config } from '../config';

const KEY_PREFIX = 'auth:';
const MAX_RATE_MAP_ENTRIES = 10_000;

const COUNT_SLIDING_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
redis.call("zremrangebyscore", key, "-inf", now - windowMs)
return redis.call("zcard", key)
`;

const RECORD_SLIDING_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local member = ARGV[3]
redis.call("zremrangebyscore", key, "-inf", now - windowMs)
redis.call("zadd", key, now, member)
redis.call("pexpire", key, windowMs)
return redis.call("zcard", key)
`;

const localStores = new Map<string, number[]>();
// Fallback in-memory për konsumimin one-time dhe lock-un e shkurtër të jti kur Redis është offline.
const localUsedJtis = new Map<string, number>();
const localLockedJtis = new Map<string, number>();
let redisClient: Redis | null = null;
let lastErrorLogAt = 0;

function logRedisErrorThrottled(err: unknown): void {
  const now = Date.now();
  if (now - lastErrorLogAt < 30_000) return;
  lastErrorLogAt = now;
  const msg = err instanceof Error ? err.message : String(err);
  console.warn(`[Redis:auth] Unavailable (${msg}) — falling back to in-memory store.`);
}

setInterval(() => {
  const now = Date.now();
  for (const [k, list] of localStores.entries()) {
    const kept = list.filter((ts) => now - ts < 5 * 60 * 1000);
    if (kept.length === 0) localStores.delete(k);
    else if (kept.length !== list.length) localStores.set(k, kept);
  }
  for (const [jti, expAt] of localUsedJtis.entries()) {
    if (expAt <= now) localUsedJtis.delete(jti);
  }
  for (const [jti, expAt] of localLockedJtis.entries()) {
    if (expAt <= now) localLockedJtis.delete(jti);
  }
}, 5 * 60 * 1000).unref();

export function getRedisClient(): Redis | null {
  if (!config.redisUrl || config.nodeEnv === 'test') {
    return null;
  }
  if (!redisClient) {
    redisClient = new Redis(config.redisUrl, {
      connectTimeout: 2500,
      commandTimeout: 1500,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      enableReadyCheck: true,
      retryStrategy: (times: number) => Math.min(times * 500, 10_000),
    });
    redisClient.on('ready', () => {
      console.log('[Redis:auth] Connected to CT 130 Redis Broker.');
    });
    redisClient.on('error', logRedisErrorThrottled);
  }
  return redisClient;
}

function getReadyRedis(): Redis | null {
  const client = getRedisClient();
  return client && client.status === 'ready' ? client : null;
}

function pruneLocal(fullKey: string, windowMs: number): number[] {
  const now = Date.now();
  const kept = (localStores.get(fullKey) || []).filter((ts) => now - ts < windowMs);
  if (kept.length === 0) {
    localStores.delete(fullKey);
  } else {
    localStores.set(fullKey, kept);
  }
  return kept;
}

export async function countSlidingAttempts(bucket: string, windowMs: number): Promise<number> {
  const fullKey = `${KEY_PREFIX}rl:${bucket}`;
  const redis = getReadyRedis();
  if (redis) {
    try {
      const count = await redis.eval(COUNT_SLIDING_LUA, 1, fullKey, String(Date.now()), String(windowMs));
      return Number(count) || 0;
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }
  return pruneLocal(fullKey, windowMs).length;
}

export async function recordSlidingAttempt(bucket: string, windowMs: number): Promise<number> {
  const fullKey = `${KEY_PREFIX}rl:${bucket}`;
  const now = Date.now();
  const redis = getReadyRedis();
  if (redis) {
    try {
      const member = `${now}-${randomBytes(4).toString('hex')}`;
      const count = await redis.eval(
        RECORD_SLIDING_LUA,
        1,
        fullKey,
        String(now),
        String(windowMs),
        member
      );
      return Number(count) || 1;
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }

  const list = pruneLocal(fullKey, windowMs);
  if (!localStores.has(fullKey) && localStores.size >= MAX_RATE_MAP_ENTRIES) {
    const oldestKey = localStores.keys().next().value;
    if (oldestKey !== undefined) localStores.delete(oldestKey);
  }
  list.push(now);
  localStores.set(fullKey, list);
  return list.length;
}

export async function clearSlidingAttempts(bucket: string): Promise<void> {
  const fullKey = `${KEY_PREFIX}rl:${bucket}`;
  localStores.delete(fullKey);
  const redis = getReadyRedis();
  if (redis) {
    try {
      await redis.del(fullKey);
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }
}

// Vala C: kontrollon & vendos një lock të shkurtër (30s, NX) para adminClient.modify(),
// në mënyrë që token-i të mos digjet nëse AD e refuzon fjalëkalimin për rregullat e kompleksitetit.
export async function acquirePasswordChangeJtiLock(
  jti: string,
  lockTtlMs = 30_000
): Promise<'ACQUIRED' | 'ALREADY_USED' | 'LOCKED'> {
  const clean = String(jti || '').trim();
  if (!clean) return 'ALREADY_USED';
  const usedKey = `${KEY_PREFIX}pwd_jti:${clean}`;
  const lockKey = `${KEY_PREFIX}pwd_jti_lock:${clean}`;
  const redis = getReadyRedis();
  if (redis) {
    try {
      const alreadyUsed = await redis.exists(usedKey);
      if (alreadyUsed) return 'ALREADY_USED';
      const locked = await redis.set(lockKey, '1', 'PX', lockTtlMs, 'NX');
      return locked === 'OK' ? 'ACQUIRED' : 'LOCKED';
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }

  const now = Date.now();
  const usedExp = localUsedJtis.get(usedKey);
  if (usedExp && usedExp > now) return 'ALREADY_USED';
  const lockExp = localLockedJtis.get(lockKey);
  if (lockExp && lockExp > now) return 'LOCKED';
  if (!localLockedJtis.has(lockKey) && localLockedJtis.size >= MAX_RATE_MAP_ENTRIES) {
    const oldestKey = localLockedJtis.keys().next().value;
    if (oldestKey !== undefined) localLockedJtis.delete(oldestKey);
  }
  localLockedJtis.set(lockKey, now + lockTtlMs);
  return 'ACQUIRED';
}

export async function releasePasswordChangeJtiLock(jti: string): Promise<void> {
  const clean = String(jti || '').trim();
  if (!clean) return;
  const lockKey = `${KEY_PREFIX}pwd_jti_lock:${clean}`;
  localLockedJtis.delete(lockKey);
  const redis = getReadyRedis();
  if (redis) {
    try {
      await redis.del(lockKey);
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }
}

// Konsumon përgjithmonë (15 min) jti-në e mustChangePasswordToken pasi ndryshimi në AD të ketë pasur sukses.
export async function markPasswordChangeJtiUsed(jti: string, ttlMs = 15 * 60 * 1000): Promise<void> {
  const clean = String(jti || '').trim();
  if (!clean) return;
  const usedKey = `${KEY_PREFIX}pwd_jti:${clean}`;
  const lockKey = `${KEY_PREFIX}pwd_jti_lock:${clean}`;
  const now = Date.now();
  const redis = getReadyRedis();
  if (redis) {
    try {
      await redis.set(usedKey, '1', 'PX', ttlMs);
      await redis.del(lockKey);
      return;
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }
  if (!localUsedJtis.has(usedKey) && localUsedJtis.size >= MAX_RATE_MAP_ENTRIES) {
    const oldestKey = localUsedJtis.keys().next().value;
    if (oldestKey !== undefined) localUsedJtis.delete(oldestKey);
  }
  localUsedJtis.set(usedKey, now + ttlMs);
  localLockedJtis.delete(lockKey);
}

// Ruajtur për kompatibilitet: konsumon atomikisht jti-në në një hap të vetëm.
export async function consumePasswordChangeJti(jti: string, ttlMs = 15 * 60 * 1000): Promise<boolean> {
  const clean = String(jti || '').trim();
  if (!clean) return false;
  const fullKey = `${KEY_PREFIX}pwd_jti:${clean}`;
  const redis = getReadyRedis();
  if (redis) {
    try {
      const res = await redis.set(fullKey, '1', 'PX', ttlMs, 'NX');
      return res === 'OK';
    } catch (err) {
      logRedisErrorThrottled(err);
    }
  }

  const now = Date.now();
  const existingExp = localUsedJtis.get(fullKey);
  if (existingExp && existingExp > now) {
    return false;
  }
  if (!localUsedJtis.has(fullKey) && localUsedJtis.size >= MAX_RATE_MAP_ENTRIES) {
    const oldestKey = localUsedJtis.keys().next().value;
    if (oldestKey !== undefined) localUsedJtis.delete(oldestKey);
  }
  localUsedJtis.set(fullKey, now + ttlMs);
  return true;
}

export async function disconnectRedis(): Promise<void> {
  if (!redisClient) return;
  const client = redisClient;
  redisClient = null;
  try {
    await client.quit();
  } catch {
    client.disconnect();
  }
}
