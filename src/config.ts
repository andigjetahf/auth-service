import { createHmac } from 'crypto';
import dotenv from 'dotenv';
dotenv.config();

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

const nodeEnv = process.env.NODE_ENV || 'production';
const isProd = nodeEnv === 'production';

// Në prodhim kërkojmë variabla eksplicite për LDAP_URL dhe LDAP_BIND_DN (pa fallback plaintext/Administrator).
const ldapUrl = (isProd
  ? requireEnv('LDAP_URL')
  : process.env.LDAP_URL?.trim() || 'ldap://192.168.20.80:389'
).trim();
if (isProd && ldapUrl.toLowerCase().startsWith('ldap://')) {
  console.warn(
    '[AuthService] PARALAJMËRIM SIGURIE: LDAP_URL përdor plaintext ldap:// në prodhim! Rekomandohet kalimi në ldaps:// (port 636).'
  );
}

const ldapBindDn = isProd
  ? requireEnv('LDAP_BIND_DN')
  : process.env.LDAP_BIND_DN?.trim() || 'CN=Administrator,CN=Users,DC=harryfultz,DC=local';

const jwtSharedSecret = requireEnv('JWT_SHARED_SECRET');
const passwordChangeSecret =
  process.env.JWT_PASSWORD_CHANGE_SECRET?.trim() ||
  createHmac('sha256', jwtSharedSecret).update('ctf-must-change-password-v1').digest('hex');

export const config = {
  port: parseInt(process.env.AUTH_PORT || '4000', 10),
  nodeEnv,
  redisUrl: process.env.REDIS_URL?.trim() || '',
  jwt: {
    secret: jwtSharedSecret,
    passwordChangeSecret,
    expiry: process.env.JWT_EXPIRY || '8h',
  },
  coreBackendUrl: (
    process.env.CORE_BACKEND_URL ||
    process.env.CORE_BACKEND_INTERNAL_URL ||
    'http://192.168.200.13:5000'
  ).replace(/\/+$/, ''),
  ldap: {
    url: ldapUrl,
    tlsRejectUnauthorized:
      (process.env.LDAP_TLS_REJECT_UNAUTHORIZED || 'true').trim().toLowerCase() !== 'false',
    bindDn: ldapBindDn,
    bindPassword: requireEnv('LDAP_BIND_PASSWORD'),
    baseDn: process.env.LDAP_BASE_DN || 'DC=harryfultz,DC=local',
    adminGroupDn: process.env.LDAP_ADMIN_GROUP_DN || 'CN=CTFAdmin,OU=Cyber,OU=Klube,OU=Viti,DC=harryfultz,DC=local',
    userGroupDn: process.env.LDAP_USER_GROUP_DN || 'CN=CTFUser,OU=Cyber,OU=Klube,OU=Viti,DC=harryfultz,DC=local',
    testerGroupDn: process.env.LDAP_TESTER_GROUP_DN || 'CN=CTFTester,OU=Cyber,OU=Klube,OU=Viti,DC=harryfultz,DC=local',
  },
  corsOrigins: (process.env.CORS_ORIGINS || 'http://192.168.200.12:3000,https://ctf.andigjeta.com')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean),
};

