import ldap from 'ldapjs';
import jwt from 'jsonwebtoken';
import { config } from './config';
import { AuthResponse, AuthenticatedUser } from './types';

export class LdapService {
  private createClient(): ldap.Client {
    const isLdaps = config.ldap.url.trim().toLowerCase().startsWith('ldaps://');
    return ldap.createClient({
      url: config.ldap.url,
      timeout: 5000,
      connectTimeout: 5000,
      ...(isLdaps
        ? { tlsOptions: { rejectUnauthorized: config.ldap.tlsRejectUnauthorized } }
        : {}),
    });
  }

  /**
   * Authenticates user against Active Directory, checks roles & "Must Change Password" flags
   */
  public async authenticate(username: string, password: string): Promise<AuthResponse> {
    const adminClient = this.createClient();

    try {
      // 1. Service Account Bind to search for user object
      await new Promise<void>((resolve, reject) => {
        adminClient.bind(config.ldap.bindDn, config.ldap.bindPassword, (err) => {
          if (err) return reject(new Error(`AD Service Account Bind Failed: ${err.message}`));
          resolve();
        });
      });

      // 2. Search for user by sAMAccountName or userPrincipalName (strip optional DOMAIN\ prefix)
      const normalizedUsername = username.includes('\\')
        ? username.split('\\').pop()!.trim()
        : username.trim();
      const sanitizedUser = this.sanitizeLdapFilter(normalizedUsername);
      const searchFilter = `(|(sAMAccountName=${sanitizedUser})(userPrincipalName=${sanitizedUser})(mail=${sanitizedUser}))`;
      const searchOptions: ldap.SearchOptions = {
        filter: searchFilter,
        scope: 'sub',
        attributes: [
          'dn',
          'sAMAccountName',
          'userPrincipalName',
          'mail',
          'displayName',
          'cn',
          'memberOf',
          'pwdLastSet',
          'userAccountControl',
        ],
      };

      const userEntry = await new Promise<any>((resolve, reject) => {
        adminClient.search(config.ldap.baseDn, searchOptions, (err, res) => {
          if (err) return reject(err);

          let entry: any = null;
          res.on('searchEntry', (item: any) => {
            entry = item.pojo;
          });
          res.on('error', (searchErr: any) => reject(searchErr));
          res.on('end', (result: any) => {
            if (result && result.status !== 0) {
              return reject(new Error(`LDAP search returned status ${result.status}`));
            }
            if (!entry) {
              return reject(new Error('USER_NOT_FOUND'));
            }
            resolve(entry);
          });
        });
      });

      adminClient.unbind(() => {});

      const userDn = userEntry.objectName;
      const attributes = userEntry.attributes.reduce((acc: any, attr: any) => {
        acc[attr.type] = attr.values.length === 1 ? attr.values[0] : attr.values;
        return acc;
      }, {});

      // 3. Always verify the user's current password via LDAP bind BEFORE checking pwdLastSet.
      // Issuing a password-change token pre-bind allowed account takeover for accounts with pwdLastSet=0.
      // Active Directory returns Win32 data 773 ONLY when the supplied password matches, and 52e when wrong.
      const userClient = this.createClient();
      let bindError: any = null;
      try {
        bindError = await new Promise<any>((resolve) => {
          userClient.bind(userDn, password, (err) => {
            if (err) return resolve(err);
            resolve(null);
          });
        });
      } finally {
        try {
          userClient.unbind(() => {});
        } catch {
          // Ignore unbind errors
        }
      }

      if (bindError) {
        return this.parseActiveDirectoryError(bindError, attributes.sAMAccountName || username, userDn);
      }

      if (attributes.pwdLastSet === '0') {
        const mustChangeToken = jwt.sign(
          { username: attributes.sAMAccountName || username, dn: userDn, action: 'MUST_CHANGE_PASSWORD' },
          config.jwt.passwordChangeSecret,
          { expiresIn: '15m' as any, issuer: 'ctf-auth-vm1-pwd-change', algorithm: 'HS256' }
        );

        return {
          status: 'MUST_CHANGE_PASSWORD',
          message: 'Active Directory policy requires you to change your password before logging in.',
          mustChangePasswordToken: mustChangeToken,
          errorCode: 'DATA_773_POSTBIND',
        };
      }

      // 5. User bind succeeded: parse Active Directory Security Groups (RBAC)
      const memberOfList: string[] = Array.isArray(attributes.memberOf)
        ? attributes.memberOf
        : attributes.memberOf ? [attributes.memberOf] : [];

      const isAdmin = this.isMemberOfGroup(memberOfList, config.ldap.adminGroupDn);
      const isUserByGroup = this.isMemberOfGroup(memberOfList, config.ldap.userGroupDn);
      const isTester = this.isMemberOfGroup(memberOfList, config.ldap.testerGroupDn);

      console.log(`[LDAP] User '${username}' groups:`, memberOfList);
      console.log(
        `[LDAP] User '${username}' resolved isAdmin: ${isAdmin}, isUserByGroup: ${isUserByGroup}, isTester: ${isTester}`
      );

      // Enforce group membership: user must be in CTFAdmin, CTFUser, or CTFTester
      if (!isAdmin && !isUserByGroup && !isTester) {
        console.warn(`[LDAP] Access denied: User '${username}' is in AD but not part of CTFAdmin, CTFUser, or CTFTester.`);
        return {
          status: 'UNAUTHORIZED_GROUP',
          message: 'Ju lutem kontaktoni me administratorin Andi Gjeta',
          errorCode: 'ERROR_NOT_IN_AUTHORIZED_GROUP',
        };
      }

      const authenticatedUser: AuthenticatedUser = {
        id: attributes.sAMAccountName || normalizedUsername,
        username: attributes.sAMAccountName || normalizedUsername,
        email: attributes.mail || attributes.userPrincipalName || `${normalizedUsername}@harryfultz.local`,
        displayName: attributes.displayName || attributes.cn || normalizedUsername,
        role: isAdmin ? 'ADMIN' : 'USER',
        isTester,
        ldapDn: userDn,
      };

      // Sign JWT with distributed shared secret for VM 2 (Frontend), VM 3 (Core Backend), and Bank
      const token = jwt.sign(
        {
          id: authenticatedUser.id,
          username: authenticatedUser.username,
          email: authenticatedUser.email,
          displayName: authenticatedUser.displayName,
          role: authenticatedUser.role,
          isTester,
          ldapDn: authenticatedUser.ldapDn,
        },
        config.jwt.secret,
        {
          expiresIn: config.jwt.expiry as any,
          issuer: 'ctf-auth-vm1',
          algorithm: 'HS256',
        }
      );

      return {
        status: 'SUCCESS',
        message: 'Active Directory authentication successful',
        token,
        user: authenticatedUser,
      };
    } catch (err: any) {
      try { adminClient.unbind(() => {}); } catch (_) {}

      if (err.message === 'USER_NOT_FOUND') {
        return {
          status: 'INVALID_CREDENTIALS',
          message: 'User does not exist in Active Directory',
        };
      }

      return {
        status: 'SERVICE_ERROR',
        message: `LDAP Service Failure: ${err.message}`,
      };
    } finally {
      try {
        adminClient.unbind(() => {});
      } catch {
        // Ignore unbind errors
      }
    }
  }

  /**
   * Parses Microsoft Active Directory Win32 data error codes embedded in LDAP error messages
   * Reference: 80090308: LdapErr: DSID-..., comment: AcceptSecurityContext error, data <HEX/DEC>, ...
   */
  private parseActiveDirectoryError(error: any, username: string, userDn: string): AuthResponse {
    const errorMsg = error.message || error.toString();

    // Data 773: User must reset password before logging in
    if (errorMsg.includes('data 773') || errorMsg.includes('data 305')) {
      const mustChangeToken = jwt.sign(
        { username, dn: userDn, action: 'MUST_CHANGE_PASSWORD' },
        config.jwt.passwordChangeSecret,
        { expiresIn: '15m' as any, issuer: 'ctf-auth-vm1-pwd-change', algorithm: 'HS256' }
      );

      return {
        status: 'MUST_CHANGE_PASSWORD',
        message: 'Active Directory: Password has expired or must be changed at next logon.',
        mustChangePasswordToken: mustChangeToken,
        errorCode: 'ERROR_PASSWORD_MUST_CHANGE_773',
      };
    }

    // Data 532: Password expired
    if (errorMsg.includes('data 532')) {
      const mustChangeToken = jwt.sign(
        { username, dn: userDn, action: 'MUST_CHANGE_PASSWORD' },
        config.jwt.passwordChangeSecret,
        { expiresIn: '15m' as any, issuer: 'ctf-auth-vm1-pwd-change', algorithm: 'HS256' }
      );

      return {
        status: 'MUST_CHANGE_PASSWORD',
        message: 'Active Directory: Password has expired and must be updated.',
        mustChangePasswordToken: mustChangeToken,
        errorCode: 'ERROR_PASSWORD_EXPIRED_532',
      };
    }

    // Data 533: Account disabled
    if (errorMsg.includes('data 533')) {
      return {
        status: 'ACCOUNT_LOCKED',
        message: 'Active Directory: Your account is disabled. Contact your instructor.',
        errorCode: 'ERROR_ACCOUNT_DISABLED_533',
      };
    }

    // Data 701: Account expired
    if (errorMsg.includes('data 701')) {
      return {
        status: 'ACCOUNT_EXPIRED',
        message: 'Active Directory: Your student account has expired.',
        errorCode: 'ERROR_ACCOUNT_EXPIRED_701',
      };
    }

    // Data 775: Account locked out
    if (errorMsg.includes('data 775')) {
      return {
        status: 'ACCOUNT_LOCKED',
        message: 'Active Directory: Account is locked due to too many failed attempts.',
        errorCode: 'ERROR_ACCOUNT_LOCKED_OUT_775',
      };
    }

    // Data 52e or default: Invalid credentials
    return {
      status: 'INVALID_CREDENTIALS',
      message: 'Invalid username or password',
      errorCode: 'ERROR_LOGON_FAILURE_52E',
    };
  }

  /**
   * Changes the user's Active Directory password via LDAP unicodePwd attribute
   */
  public async changePassword(
    mustChangePasswordToken: string,
    newPassword: string
  ): Promise<{ success: boolean; message: string }> {
    const adminClient = this.createClient();
    try {
      const decoded = jwt.verify(mustChangePasswordToken, config.jwt.passwordChangeSecret, {
        issuer: 'ctf-auth-vm1-pwd-change',
        algorithms: ['HS256'],
      }) as any;
      if (decoded.action !== 'MUST_CHANGE_PASSWORD' || !decoded.dn) {
        throw new Error('Invalid password change token');
      }

      await new Promise<void>((resolve, reject) => {
        adminClient.bind(config.ldap.bindDn, config.ldap.bindPassword, (err) => {
          if (err) return reject(err);
          resolve();
        });
      });

      // Active Directory requires password encoded in UTF-16LE wrapped in quotation marks
      const encodedPassword = Buffer.from(`"${newPassword}"`, 'utf16le');

      const change = new ldap.Change({
        operation: 'replace',
        modification: {
          unicodePwd: encodedPassword,
          pwdLastSet: '-1', // Clears "must change password at next logon" flag
        },
      });

      await new Promise<void>((resolve, reject) => {
        adminClient.modify(decoded.dn, change, (err) => {
          if (err) return reject(err);
          resolve();
        });
      });

      return { success: true, message: 'Active Directory password changed successfully. You may now log in.' };
    } catch (err: any) {
      return { success: false, message: `Failed to change AD password: ${err.message}` };
    } finally {
      try {
        adminClient.unbind(() => {});
      } catch {
        // Ignore unbind errors
      }
    }
  }

  public async listTesterGroupMembers(): Promise<AuthenticatedUser[]> {
    const adminClient = this.createClient();
    try {
      await new Promise<void>((resolve, reject) => {
        adminClient.bind(config.ldap.bindDn, config.ldap.bindPassword, (err) => {
          if (err) return reject(new Error(`AD Service Account Bind Failed: ${err.message}`));
          resolve();
        });
      });

      const escapedTesterDn = this.sanitizeLdapFilter(config.ldap.testerGroupDn);
      const searchFilter = `(&(objectCategory=person)(objectClass=user)(|(memberOf=${escapedTesterDn})(memberOf:1.2.840.113556.1.4.1941:=${escapedTesterDn})))`;
      const searchOptions: ldap.SearchOptions = {
        filter: searchFilter,
        scope: 'sub',
        attributes: [
          'dn',
          'distinguishedName',
          'sAMAccountName',
          'userPrincipalName',
          'mail',
          'displayName',
          'cn',
          'memberOf',
          'userAccountControl',
        ],
      };

      const entries = await new Promise<any[]>((resolve, reject) => {
        adminClient.search(config.ldap.baseDn, searchOptions, (err, res) => {
          if (err) return reject(err);
          const list: any[] = [];
          res.on('searchEntry', (item: any) => {
            list.push(item.pojo);
          });
          res.on('error', (searchErr: any) => reject(searchErr));
          res.on('end', () => resolve(list));
        });
      });

      const testers: AuthenticatedUser[] = [];
      for (const entry of entries) {
        const attrs = (entry.attributes || []).reduce((acc: any, attr: any) => {
          acc[attr.type] = attr.values.length === 1 ? attr.values[0] : attr.values;
          return acc;
        }, {});
        const username = String(attrs.sAMAccountName || '').trim();
        if (!username) continue;

        const uac = parseInt(String(attrs.userAccountControl || '0'), 10);
        if (!Number.isNaN(uac) && (uac & 2) !== 0) continue; // Skip disabled AD accounts

        const memberOfList: string[] = Array.isArray(attrs.memberOf)
          ? attrs.memberOf
          : attrs.memberOf
          ? [attrs.memberOf]
          : [];
        const isAdmin = this.isMemberOfGroup(memberOfList, config.ldap.adminGroupDn);
        const ldapDn = String(attrs.distinguishedName || entry.objectName || '').trim();

        testers.push({
          id: username,
          username,
          email: String(attrs.mail || attrs.userPrincipalName || `${username}@harryfultz.local`).trim(),
          displayName: String(attrs.displayName || attrs.cn || username).trim(),
          role: isAdmin ? 'ADMIN' : 'USER',
          isTester: true,
          ldapDn,
        });
      }

      return testers;
    } finally {
      try {
        adminClient.unbind(() => {});
      } catch {
        // Ignore unbind errors
      }
    }
  }

  private isMemberOfGroup(memberOfList: string[], targetGroupDn: string): boolean {
    const normalizeDn = (dn: string) => dn.toLowerCase().replace(/\s*,\s*/g, ',').trim();
    const targetDn = normalizeDn(targetGroupDn);
    if (!targetDn) return false;
    const targetCnMatch = targetDn.match(/^(cn=[^,]+)/);
    const targetCn = targetCnMatch ? targetCnMatch[1] : '';

    return memberOfList.some((groupDn: string) => {
      const normalized = normalizeDn(groupDn);
      return (
        normalized === targetDn ||
        normalized.includes(targetDn) ||
        (Boolean(targetCn) && (normalized === targetCn || normalized.startsWith(targetCn + ',')))
      );
    });
  }

  private sanitizeLdapFilter(input: string): string {
    return input.replace(/[\\*()\0]/g, (ch) => {
      switch (ch) {
        case '\\':
          return '\\5c';
        case '*':
          return '\\2a';
        case '(':
          return '\\28';
        case ')':
          return '\\29';
        case '\0':
          return '\\00';
        default:
          return ch;
      }
    });
  }
}

export const ldapService = new LdapService();

