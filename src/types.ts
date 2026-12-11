export type AuthStatus =
  | 'SUCCESS'
  | 'MUST_CHANGE_PASSWORD'
  | 'ACCOUNT_LOCKED'
  | 'ACCOUNT_EXPIRED'
  | 'INVALID_CREDENTIALS'
  | 'UNAUTHORIZED_GROUP'
  | 'MAINTENANCE_MODE'
  | 'SERVICE_ERROR';

export type UserRole = 'ADMIN' | 'USER';

export interface AuthenticatedUser {
  id: string;
  username: string;
  email: string;
  displayName: string;
  role: UserRole;
  isTester?: boolean;
  ldapDn: string;
}

export interface AuthResponse {
  status: AuthStatus;
  message: string;
  token?: string;
  user?: AuthenticatedUser;
  mustChangePasswordToken?: string;
  errorCode?: string;
}

