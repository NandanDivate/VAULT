import { describe, expect, it } from 'vitest';
import {
  DEFAULT_KDF_PARAMS_TYPED,
  bytesToBase64,
  deriveAccountKeys,
  deriveRecoveryKeys,
  randomBytes,
  randomUuid,
  recoveryAad,
  unwrapKeyBytes,
  vaultAad,
  wrapKey
} from '@vault/shared';
import { createTestCluster, extractCookie } from './test-helpers.js';
import { PROXY_CLIENT_IP_HEADER, PROXY_SECRET_HEADER } from './security.js';

describe('authentication and session security', () => {
  it('supports register, stable fake prelogin salt, login, wrong password, and logout', async () => {
    const cluster = await createTestCluster(3);
    try {
      const { app, origin } = cluster;

      // Unknown email returns stable fake salt
      const fake1 = await app.inject({
        method: 'POST',
        url: '/auth/prelogin',
        headers: { origin },
        payload: { email: 'nobody@example.com' }
      });
      const fake2 = await app.inject({
        method: 'POST',
        url: '/auth/prelogin',
        headers: { origin },
        payload: { email: 'nobody@example.com' }
      });
      const fakeOther = await app.inject({
        method: 'POST',
        url: '/auth/prelogin',
        headers: { origin },
        payload: { email: 'other@example.com' }
      });
      expect(fake1.statusCode).toBe(200);
      expect(fake1.json().salt).toBe(fake2.json().salt);
      expect(fake1.json().salt).not.toBe(fakeOther.json().salt);

      // Register
      const userId = randomUuid();
      const salt = randomBytes(16);
      const master = randomBytes(32);
      const vaultKey = randomBytes(32);
      const recoveryKey = randomBytes(32);
      const { authKey, kek } = await deriveAccountKeys(master);
      const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recoveryKey);
      const wrappedVaultKey = bytesToBase64(await wrapKey(kek, vaultKey, vaultAad(userId)));
      const recoveryWrappedKey = bytesToBase64(
        await wrapKey(recoveryKek, vaultKey, recoveryAad(userId))
      );

      // Missing Origin must be rejected (403)
      const noOrigin = await app.inject({
        method: 'POST',
        url: '/auth/register',
        payload: {
          userId,
          email: 'alice@example.com',
          salt: bytesToBase64(salt),
          kdfParams: DEFAULT_KDF_PARAMS_TYPED,
          authKey: bytesToBase64(authKey),
          wrappedVaultKey,
          recoveryWrappedKey,
          recoveryAuth: bytesToBase64(recoveryAuth)
        }
      });
      expect(noOrigin.statusCode).toBe(403);

      const regRes = await app.inject({
        method: 'POST',
        url: '/auth/register',
        headers: { origin },
        payload: {
          userId,
          email: 'alice@example.com',
          salt: bytesToBase64(salt),
          kdfParams: DEFAULT_KDF_PARAMS_TYPED,
          authKey: bytesToBase64(authKey),
          wrappedVaultKey,
          recoveryWrappedKey,
          recoveryAuth: bytesToBase64(recoveryAuth)
        }
      });
      expect(regRes.statusCode).toBe(201);
      const regCookie = extractCookie(regRes);
      expect(regCookie).toContain('vault_session=');

      // Prelogin returns real salt
      const preRes = await app.inject({
        method: 'POST',
        url: '/auth/prelogin',
        headers: { origin },
        payload: { email: 'alice@example.com' }
      });
      expect(preRes.json().salt).toBe(bytesToBase64(salt));

      // Wrong password fails
      const badLogin = await app.inject({
        method: 'POST',
        url: '/auth/login',
        headers: { origin },
        payload: { email: 'alice@example.com', authKey: bytesToBase64(randomBytes(32)) }
      });
      expect(badLogin.statusCode).toBe(401);

      // Good login succeeds
      const loginRes = await app.inject({
        method: 'POST',
        url: '/auth/login',
        headers: { origin },
        payload: { email: 'alice@example.com', authKey: bytesToBase64(authKey) }
      });
      expect(loginRes.statusCode).toBe(200);
      expect(loginRes.json().wrappedVaultKey).toBe(wrappedVaultKey);
      const loginCookie = extractCookie(loginRes);

      // Me works
      const meRes = await app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: loginCookie }
      });
      expect(meRes.statusCode).toBe(200);
      expect(meRes.json().userId).toBe(userId);

      // Logout invalidates session
      const logoutRes = await app.inject({
        method: 'POST',
        url: '/auth/logout',
        headers: { origin, cookie: loginCookie }
      });
      expect(logoutRes.statusCode).toBe(200);

      const meAfterLogout = await app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: loginCookie }
      });
      expect(meAfterLogout.statusCode).toBe(401);

      // Change password using regCookie revokes old session
      const newMaster = randomBytes(32);
      const newSalt = randomBytes(16);
      const { authKey: newAuthKey, kek: newKek } = await deriveAccountKeys(newMaster);
      const newWrappedVault = bytesToBase64(await wrapKey(newKek, vaultKey, vaultAad(userId)));
      const pwRes = await app.inject({
        method: 'POST',
        url: '/auth/password',
        headers: { origin, cookie: regCookie },
        payload: {
          currentAuthKey: bytesToBase64(authKey),
          newSalt: bytesToBase64(newSalt),
          newKdfParams: DEFAULT_KDF_PARAMS_TYPED,
          newAuthKey: bytesToBase64(newAuthKey),
          newWrappedVaultKey: newWrappedVault
        }
      });
      expect(pwRes.statusCode).toBe(200);
      const newCookie = extractCookie(pwRes);
      expect(newCookie).not.toBe(regCookie);

      // Old session cookie stops working
      const oldSessionCheck = await app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: regCookie }
      });
      expect(oldSessionCheck.statusCode).toBe(401);

      // Old password stops working
      const oldPwLogin = await app.inject({
        method: 'POST',
        url: '/auth/login',
        headers: { origin },
        payload: { email: 'alice@example.com', authKey: bytesToBase64(authKey) }
      });
      expect(oldPwLogin.statusCode).toBe(401);

      // Recovery unwraps vaultKey, sets new password & recovery key, revokes all sessions
      const recStart = await app.inject({
        method: 'POST',
        url: '/auth/recovery/start',
        headers: { origin },
        payload: { email: 'alice@example.com', recoveryAuth: bytesToBase64(recoveryAuth) }
      });
      expect(recStart.statusCode).toBe(200);
      const { recoveryToken, recoveryWrappedKey: returnedRecWrap } = recStart.json();

      const unwrappedVk = await unwrapKeyBytes(
        recoveryKek,
        Buffer.from(returnedRecWrap, 'base64'),
        recoveryAad(userId)
      );
      expect(Buffer.from(unwrappedVk).equals(Buffer.from(vaultKey))).toBe(true);

      const finalMaster = randomBytes(32);
      const finalRecoveryKey = randomBytes(32);
      const { authKey: finalAuth, kek: finalKek } = await deriveAccountKeys(finalMaster);
      const { recoveryAuth: finalRecAuth, recoveryKek: finalRecKek } =
        await deriveRecoveryKeys(finalRecoveryKey);

      const recFinish = await app.inject({
        method: 'POST',
        url: '/auth/recovery/finish',
        headers: { origin },
        payload: {
          recoveryToken,
          newSalt: bytesToBase64(randomBytes(16)),
          newKdfParams: DEFAULT_KDF_PARAMS_TYPED,
          newAuthKey: bytesToBase64(finalAuth),
          newWrappedVaultKey: bytesToBase64(await wrapKey(finalKek, unwrappedVk, vaultAad(userId))),
          newRecoveryWrappedKey: bytesToBase64(
            await wrapKey(finalRecKek, unwrappedVk, recoveryAad(userId))
          ),
          newRecoveryAuth: bytesToBase64(finalRecAuth)
        }
      });
      expect(recFinish.statusCode).toBe(200);

      // All previous sessions revoked
      const postRecMe = await app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: newCookie }
      });
      expect(postRecMe.statusCode).toBe(401);

      // Old recovery key no longer works
      const oldRecStart = await app.inject({
        method: 'POST',
        url: '/auth/recovery/start',
        headers: { origin },
        payload: { email: 'alice@example.com', recoveryAuth: bytesToBase64(recoveryAuth) }
      });
      expect(oldRecStart.statusCode).toBe(401);
    } finally {
      await cluster.destroy();
    }
  });

  it('triggers HTTP 429 rate limiting on repeated login attempts', async () => {
    const cluster = await createTestCluster(3, {
      rateLimits: {
        prelogin: { max: 3, windowMs: 60_000 },
        login: { max: 3, windowMs: 60_000 },
        register: { max: 10, windowMs: 60_000 },
        recovery: { max: 3, windowMs: 60_000 }
      }
    });
    try {
      const { app, origin } = cluster;
      for (let i = 0; i < 3; i++) {
        const res = await app.inject({
          method: 'POST',
          url: '/auth/login',
          headers: { origin },
          payload: { email: 'rate@example.com', authKey: bytesToBase64(randomBytes(32)) }
        });
        expect(res.statusCode).toBe(401);
      }
      const blocked = await app.inject({
        method: 'POST',
        url: '/auth/login',
        headers: { origin },
        payload: { email: 'rate@example.com', authKey: bytesToBase64(randomBytes(32)) }
      });
      expect(blocked.statusCode).toBe(429);
      expect(blocked.headers['retry-after']).toBeDefined();
    } finally {
      await cluster.destroy();
    }
  });

  it('enforces idle and absolute session timeouts', async () => {
    const cluster = await createTestCluster(3, {
      sessionIdleMs: 1000,
      sessionAbsoluteMs: 3000
    });
    try {
      const { app, db, origin } = cluster;
      const userId = randomUuid();
      const master = randomBytes(32);
      const vaultKey = randomBytes(32);
      const recKey = randomBytes(32);
      const { authKey, kek } = await deriveAccountKeys(master);
      const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recKey);

      const reg = await app.inject({
        method: 'POST',
        url: '/auth/register',
        headers: { origin },
        payload: {
          userId,
          email: 'timeout@example.com',
          salt: bytesToBase64(randomBytes(16)),
          kdfParams: DEFAULT_KDF_PARAMS_TYPED,
          authKey: bytesToBase64(authKey),
          wrappedVaultKey: bytesToBase64(await wrapKey(kek, vaultKey, vaultAad(userId))),
          recoveryWrappedKey: bytesToBase64(await wrapKey(recoveryKek, vaultKey, recoveryAad(userId))),
          recoveryAuth: bytesToBase64(recoveryAuth)
        }
      });
      const cookie = extractCookie(reg);

      // Backdate last_seen beyond idle timeout
      await db.query("UPDATE sessions SET last_seen = NOW() - INTERVAL '10 seconds' WHERE user_id = $1", [userId]);
      const idleRes = await app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie }
      });
      expect(idleRes.statusCode).toBe(401);

      // Login again, backdate expires_at beyond absolute timeout
      const login = await app.inject({
        method: 'POST',
        url: '/auth/login',
        headers: { origin },
        payload: { email: 'timeout@example.com', authKey: bytesToBase64(authKey) }
      });
      const cookie2 = extractCookie(login);
      await db.query("UPDATE sessions SET expires_at = NOW() - INTERVAL '10 seconds' WHERE user_id = $1", [userId]);
      const absRes = await app.inject({
        method: 'GET',
        url: '/auth/me',
        headers: { cookie: cookie2 }
      });
      expect(absRes.statusCode).toBe(401);
    } finally {
      await cluster.destroy();
    }
  });

  it('prevents X-Forwarded-For spoofing on direct requests and supports trusted Caddy & Cloudflare Pages proxies', async () => {
    const proxySecret = randomBytes(32).toString('hex');
    const directCluster = await createTestCluster(2, {
      trustedProxies: [],
      proxySharedSecret: proxySecret,
      rateLimits: {
        prelogin: { max: 2, windowMs: 60_000 },
        login: { max: 2, windowMs: 60_000 },
        register: { max: 10, windowMs: 60_000 },
        recovery: { max: 2, windowMs: 60_000 }
      }
    });
    try {
      const { app, origin } = directCluster;
      // Direct request spoofing X-Forwarded-For and X-Vault-Client-IP WITHOUT valid secret -> still rate-limited by socket IP
      for (let i = 0; i < 2; i++) {
        const res = await app.inject({
          method: 'POST',
          url: '/auth/login',
          remoteAddress: '198.51.100.10',
          headers: {
            origin,
            'x-forwarded-for': `203.0.113.${i + 1}`,
            [PROXY_CLIENT_IP_HEADER]: `203.0.113.${i + 50}`,
            [PROXY_SECRET_HEADER]: 'wrong-secret'
          },
          payload: { email: `spoof${i}@example.com`, authKey: bytesToBase64(randomBytes(32)) }
        });
        expect(res.statusCode).toBe(401);
      }
      const blocked = await app.inject({
        method: 'POST',
        url: '/auth/login',
        remoteAddress: '198.51.100.10',
        headers: { origin, 'x-forwarded-for': '203.0.113.99' },
        payload: { email: 'spoof99@example.com', authKey: bytesToBase64(randomBytes(32)) }
      });
      expect(blocked.statusCode).toBe(429);

      // Authentic Cloudflare Pages proxy request with valid shared secret uses distinct real client IP
      const proxied = await app.inject({
        method: 'POST',
        url: '/auth/login',
        remoteAddress: '198.51.100.10',
        headers: {
          origin,
          [PROXY_SECRET_HEADER]: proxySecret,
          [PROXY_CLIENT_IP_HEADER]: '203.0.113.42'
        },
        payload: { email: 'legit-user@example.com', authKey: bytesToBase64(randomBytes(32)) }
      });
      expect(proxied.statusCode).toBe(401);
    } finally {
      await directCluster.destroy();
    }

    // Caddy mode: explicit trusted CIDR ignores spoofed leftmost X-Forwarded-For entry
    const caddyCluster = await createTestCluster(2, {
      trustedProxies: ['10.0.0.0/8'],
      rateLimits: {
        prelogin: { max: 2, windowMs: 60_000 },
        login: { max: 2, windowMs: 60_000 },
        register: { max: 10, windowMs: 60_000 },
        recovery: { max: 2, windowMs: 60_000 }
      }
    });
    try {
      const { app, origin } = caddyCluster;
      for (let i = 0; i < 2; i++) {
        const res = await app.inject({
          method: 'POST',
          url: '/auth/login',
          remoteAddress: '10.1.2.3',
          headers: {
            origin,
            // Attacker sends fake leftmost IP; Caddy appends real IP 203.0.113.7
            'x-forwarded-for': `1.2.3.${i}, 203.0.113.7`
          },
          payload: { email: `caddy${i}@example.com`, authKey: bytesToBase64(randomBytes(32)) }
        });
        expect(res.statusCode).toBe(401);
      }
      const blocked = await app.inject({
        method: 'POST',
        url: '/auth/login',
        remoteAddress: '10.1.2.3',
        headers: { origin, 'x-forwarded-for': '8.8.8.8, 203.0.113.7' },
        payload: { email: 'caddy3@example.com', authKey: bytesToBase64(randomBytes(32)) }
      });
      expect(blocked.statusCode).toBe(429);
    } finally {
      await caddyCluster.destroy();
    }
  });

  it('supports disabling registration and capping total accounts', async () => {
    const makePayload = async (email: string) => {
      const userId = randomUuid();
      const master = randomBytes(32);
      const vaultKey = randomBytes(32);
      const recKey = randomBytes(32);
      const { authKey, kek } = await deriveAccountKeys(master);
      const { recoveryAuth, recoveryKek } = await deriveRecoveryKeys(recKey);
      return {
        userId,
        email,
        salt: bytesToBase64(randomBytes(16)),
        kdfParams: DEFAULT_KDF_PARAMS_TYPED,
        authKey: bytesToBase64(authKey),
        wrappedVaultKey: bytesToBase64(await wrapKey(kek, vaultKey, vaultAad(userId))),
        recoveryWrappedKey: bytesToBase64(await wrapKey(recoveryKek, vaultKey, recoveryAad(userId))),
        recoveryAuth: bytesToBase64(recoveryAuth)
      };
    };

    const closedCluster = await createTestCluster(2, { registrationEnabled: false });
    try {
      const cfgRes = await closedCluster.app.inject({ method: 'GET', url: '/auth/config' });
      expect(cfgRes.statusCode).toBe(200);
      expect(cfgRes.json()).toEqual({ registrationEnabled: false });

      const reg = await closedCluster.app.inject({
        method: 'POST',
        url: '/auth/register',
        headers: { origin: closedCluster.origin },
        payload: await makePayload('closed@example.com')
      });
      expect(reg.statusCode).toBe(403);
    } finally {
      await closedCluster.destroy();
    }

    const cappedCluster = await createTestCluster(2, { maxAccounts: 2 });
    try {
      expect(
        (
          await cappedCluster.app.inject({
            method: 'POST',
            url: '/auth/register',
            headers: { origin: cappedCluster.origin },
            payload: await makePayload('u1@example.com')
          })
        ).statusCode
      ).toBe(201);
      expect(
        (
          await cappedCluster.app.inject({
            method: 'POST',
            url: '/auth/register',
            headers: { origin: cappedCluster.origin },
            payload: await makePayload('u2@example.com')
          })
        ).statusCode
      ).toBe(201);
      const third = await cappedCluster.app.inject({
        method: 'POST',
        url: '/auth/register',
        headers: { origin: cappedCluster.origin },
        payload: await makePayload('u3@example.com')
      });
      expect(third.statusCode).toBe(403);
    } finally {
      await cappedCluster.destroy();
    }
  });
});
