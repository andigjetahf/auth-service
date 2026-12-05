import dotenv from 'dotenv';
dotenv.config();

function requireEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

const devMockAuth = process.env.DEV_MOCK_AUTH === 'true';

export const config = {
  port: parseInt(process.env.AUTH_PORT || '4000', 10),
  nodeEnv: process.env.NODE_ENV || 'production',
  jwt: {
    secret: requireEnv('JWT_SHARED_SECRET'),
    expiry: process.env.JWT_EXPIRY || '8h',
  },
  ldap: {
    url: process.env.LDAP_URL || 'ldap://192.168.20.80:389',
    bindDn: process.env.LDAP_BIND_DN || 'CN=Administrator,CN=Users,DC=harryfultz,DC=local',
    bindPassword: devMockAuth
      ? process.env.LDAP_BIND_PASSWORD || ''
      : requireEnv('LDAP_BIND_PASSWORD'),
    baseDn: process.env.LDAP_BASE_DN || 'DC=harryfultz,DC=local',
    adminGroupDn: process.env.LDAP_ADMIN_GROUP_DN || 'CN=CTFAdmin,OU=Cyber,OU=Klube,OU=Viti,DC=harryfultz,DC=local',
    userGroupDn: process.env.LDAP_USER_GROUP_DN || 'CN=CTFUser,OU=Cyber,OU=Klube,OU=Viti,DC=harryfultz,DC=local',
  },
  devMockAuth,
  adminUsernames: (process.env.ADMIN_USERNAMES || 'admin')
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
};

