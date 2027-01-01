import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  DEFAULT_KDF_PARAMS_TYPED,
  RECOVERY_TOKEN_TTL_MS,
  SESSION_COOKIE_NAME,
  loginRequestSchema,
  passwordChangeRequestSchema,
  preloginRequestSchema,
  recoveryFinishRequestSchema,
  recoveryStartRequestSchema,
  registerRequestSchema
} from '@vault/shared';
import type { AppConfig, RateLimitConfig } from './config.js';
import type { DbClient, DbExecutor } from './db.js';
import {
  SlidingWindowRateLimiter,
  computeFakeSalt,
  dummyVerifyAuthSecret,
  getClientIp,
  hashAuthSecret,
  randomTokenHex,
  sha256HexNode,
  verifyAuthSecret
} from './security.js';

export interface AuthenticatedSession {
  tokenHash: string;
  userId: string;
  email: string;
  wrappedVaultKey: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    session?: AuthenticatedSession;
  }
}

interface UserRow {
  id: string;
  email: string;
  salt: string;
  kdf_params: Record<string, unknown>;
  auth_hash: string;
  wrapped_vault_key: string;
  recovery_wrapped_key: string;
  recovery_auth_hash: string;
}

interface SessionRow {
  token_hash: string;
  user_id: string;
  email: string;
  wrapped_vault_key: string;
  last_seen: string | Date;
  expires_at: string | Date;
}

export function createRateLimitChecker(limiter: SlidingWindowRateLimiter, config: AppConfig) {
  return (
    req: FastifyRequest,
    reply: FastifyReply,
    bucket: string,
    rule: RateLimitConfig,
    email?: string
  ): boolean => {
    const ip = getClientIp(req, config);
    const ipResult = limiter.check(`${bucket}:ip:${ip}`, rule.max, rule.windowMs);
    if (!ipResult.allowed) {
      reply.header('Retry-After', String(ipResult.retryAfterSeconds));
      reply.code(429).send({ error: 'Too many requests' });
      return false;
    }
    if (email) {
      const emailResult = limiter.check(`${bucket}:email:${email}`, rule.max, rule.windowMs);
      if (!emailResult.allowed) {
        reply.header('Retry-After', String(emailResult.retryAfterSeconds));
        reply.code(429).send({ error: 'Too many requests' });
        return false;
      }
    }
    return true;
  };
}

function setSessionCookie(reply: FastifyReply, token: string, config: AppConfig): void {
  reply.setCookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: 'strict',
    path: '/',
    maxAge: Math.floor(config.sessionAbsoluteMs / 1000)
  });
}

function clearSessionCookie(reply: FastifyReply, config: AppConfig): void {
  reply.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: 'strict',
    path: '/'
  });
}

async function createSession(
  exec: DbExecutor,
  userId: string,
  config: AppConfig
): Promise<string> {
  const token = randomTokenHex(32);
  const tokenHash = sha256HexNode(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + config.sessionAbsoluteMs);
  await exec.query(
    `INSERT INTO sessions (token_hash, user_id, created_at, last_seen, expires_at)
     VALUES ($1, $2, $3, $3, $4)`,
    [tokenHash, userId, now.toISOString(), expiresAt.toISOString()]
  );
  return token;
}

export function createRequireAuth(db: DbClient, config: AppConfig) {
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const rawToken = req.cookies[SESSION_COOKIE_NAME];
    if (!rawToken || !/^[0-9a-f]{64}$/.test(rawToken)) {
      reply.code(401).send({ error: 'Authentication required' });
      return;
    }
    const tokenHash = sha256HexNode(rawToken);
    const res = await db.query<SessionRow>(
      `SELECT s.token_hash, s.user_id, s.last_seen, s.expires_at, u.email, u.wrapped_vault_key
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1`,
      [tokenHash]
    );
    const row = res.rows[0];
    if (!row) {
      clearSessionCookie(reply, config);
      reply.code(401).send({ error: 'Invalid or expired session' });
      return;
    }

    const now = Date.now();
    const lastSeen = new Date(row.last_seen).getTime();
    const expiresAt = new Date(row.expires_at).getTime();
    if (now > expiresAt || now - lastSeen > config.sessionIdleMs) {
      await db.query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
      clearSessionCookie(reply, config);
      reply.code(401).send({ error: 'Session expired' });
      return;
    }

    await db.query('UPDATE sessions SET last_seen = $1 WHERE token_hash = $2', [
      new Date(now).toISOString(),
      tokenHash
    ]);

    req.session = {
      tokenHash: row.token_hash,
      userId: row.user_id,
      email: row.email,
      wrappedVaultKey: row.wrapped_vault_key
    };
  };
}

export function registerAuthRoutes(
  app: FastifyInstance,
  db: DbClient,
  config: AppConfig,
  limiter: SlidingWindowRateLimiter
): void {
  const checkLimit = createRateLimitChecker(limiter, config);
  const requireAuth = createRequireAuth(db, config);
  const argonOpts = {
    memoryKiB: config.serverArgon2MemoryKiB,
    timeCost: config.serverArgon2TimeCost
  };

  app.get('/auth/config', async (_req, reply) => {
    return reply.send({
      registrationEnabled: config.registrationEnabled ?? true
    });
  });

  app.post('/auth/prelogin', async (req, reply) => {
    const parsed = preloginRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid email' });
    }
    const { email } = parsed.data;
    if (!checkLimit(req, reply, 'prelogin', config.rateLimits.prelogin, email)) return;

    const res = await db.query<Pick<UserRow, 'salt' | 'kdf_params'>>(
      'SELECT salt, kdf_params FROM users WHERE email = $1',
      [email]
    );
    const user = res.rows[0];
    if (!user) {
      return reply.send({
        salt: computeFakeSalt(config.preloginHmacSecret, email),
        kdfParams: DEFAULT_KDF_PARAMS_TYPED
      });
    }
    return reply.send({
      salt: user.salt,
      kdfParams: user.kdf_params
    });
  });

  app.post('/auth/register', async (req, reply) => {
    if (config.registrationEnabled === false) {
      return reply.code(403).send({ error: 'Registration is currently disabled' });
    }
    const parsed = registerRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid registration payload' });
    }
    const data = parsed.data;
    if (!checkLimit(req, reply, 'register', config.rateLimits.register, data.email)) return;

    const [authHash, recoveryAuthHash] = await Promise.all([
      hashAuthSecret(data.authKey, argonOpts),
      hashAuthSecret(data.recoveryAuth, argonOpts)
    ]);

    const maxAccounts = config.maxAccounts ?? 0;
    let insertStatus: 'created' | 'limit' | 'duplicate';
    try {
      insertStatus = await db.transaction(async (tx) => {
        if (maxAccounts > 0) {
          // Serialize account-cap check across concurrent registration requests
          await tx.query('SELECT pg_advisory_xact_lock(789456123)');
          const countRes = await tx.query<{ cnt: string | number }>(
            'SELECT COUNT(*) AS cnt FROM users'
          );
          if (Number(countRes.rows[0]?.cnt ?? 0) >= maxAccounts) {
            return 'limit';
          }
        }
        await tx.query(
          `INSERT INTO users
           (id, email, salt, kdf_params, auth_hash, wrapped_vault_key, recovery_wrapped_key, recovery_auth_hash)
           VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8)`,
          [
            data.userId,
            data.email,
            data.salt,
            JSON.stringify(data.kdfParams),
            authHash,
            data.wrappedVaultKey,
            data.recoveryWrappedKey,
            recoveryAuthHash
          ]
        );
        return 'created';
      });
    } catch (err: unknown) {
      const code = (err as { code?: string })?.code;
      if (code === '23505') {
        insertStatus = 'duplicate';
      } else {
        throw err;
      }
    }

    if (insertStatus === 'limit') {
      return reply.code(403).send({ error: 'Account limit reached' });
    }
    if (insertStatus === 'duplicate') {
      return reply.code(409).send({ error: 'Account already exists' });
    }

    const token = await createSession(db, data.userId, config);
    setSessionCookie(reply, token, config);
    return reply.code(201).send({
      userId: data.userId,
      email: data.email
    });
  });

  app.post('/auth/login', async (req, reply) => {
    const parsed = loginRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid login payload' });
    }
    const { email, authKey } = parsed.data;
    if (!checkLimit(req, reply, 'login', config.rateLimits.login, email)) return;

    const res = await db.query<Pick<UserRow, 'id' | 'email' | 'auth_hash' | 'wrapped_vault_key'>>(
      'SELECT id, email, auth_hash, wrapped_vault_key FROM users WHERE email = $1',
      [email]
    );
    const user = res.rows[0];
    if (!user) {
      await dummyVerifyAuthSecret(authKey, argonOpts);
      return reply.code(401).send({ error: 'Invalid email or password' });
    }

    const ok = await verifyAuthSecret(user.auth_hash, authKey);
    if (!ok) {
      return reply.code(401).send({ error: 'Invalid email or password' });
    }

    const token = await createSession(db, user.id, config);
    setSessionCookie(reply, token, config);
    return reply.send({
      userId: user.id,
      email: user.email,
      wrappedVaultKey: user.wrapped_vault_key
    });
  });

  app.post('/auth/logout', async (req, reply) => {
    const rawToken = req.cookies[SESSION_COOKIE_NAME];
    if (rawToken && /^[0-9a-f]{64}$/.test(rawToken)) {
      await db.query('DELETE FROM sessions WHERE token_hash = $1', [sha256HexNode(rawToken)]);
    }
    clearSessionCookie(reply, config);
    return reply.send({ ok: true });
  });

  app.get('/auth/me', { preHandler: requireAuth }, async (req, reply) => {
    const session = req.session!;
    const [usageRes, poolRes] = await Promise.all([
      db.query<{ used_bytes: string | number | null }>(
        `SELECT COALESCE(SUM(c.size), 0) AS used_bytes
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE f.owner_id = $1 AND f.status IN ('pending', 'ready')`,
        [session.userId]
      ),
      db.query<{ total_bytes: string | number | null }>(
        `SELECT COALESCE(SUM(c.size), 0) AS total_bytes
         FROM chunks c
         JOIN files f ON f.id = c.file_id
         WHERE f.status IN ('pending', 'ready')`
      )
    ]);
    const usedBytes = Number(usageRes.rows[0]?.used_bytes ?? 0);
    const totalUsedRaw = Number(poolRes.rows[0]?.total_bytes ?? 0);
    // Round global pool usage to the nearest 100 MiB to obscure individual small uploads/deletes
    const ROUND_STEP = 100 * 1024 * 1024;
    const poolUsedBytesRounded = Math.min(
      config.totalStorageBytes,
      Math.round(totalUsedRaw / ROUND_STEP) * ROUND_STEP
    );
    return reply.send({
      userId: session.userId,
      email: session.email,
      wrappedVaultKey: session.wrappedVaultKey,
      usedBytes,
      quotaBytes: config.userQuotaBytes,
      poolUsedBytesRounded,
      poolQuotaBytes: config.totalStorageBytes,
      maxFileSizeBytes: config.maxFileSizeBytes,
      isAdmin: (config.adminEmails ?? []).includes(session.email.toLowerCase())
    });
  });

  app.post('/auth/password', { preHandler: requireAuth }, async (req, reply) => {
    const session = req.session!;
    const parsed = passwordChangeRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid password change payload' });
    }
    const data = parsed.data;
    if (!checkLimit(req, reply, 'login', config.rateLimits.login, session.email)) return;

    const userRes = await db.query<Pick<UserRow, 'auth_hash'>>(
      'SELECT auth_hash FROM users WHERE id = $1',
      [session.userId]
    );
    const user = userRes.rows[0];
    if (!user || !(await verifyAuthSecret(user.auth_hash, data.currentAuthKey))) {
      return reply.code(401).send({ error: 'Current password is incorrect' });
    }

    const newAuthHash = await hashAuthSecret(data.newAuthKey, argonOpts);
    const freshToken = await db.transaction(async (tx) => {
      await tx.query(
        `UPDATE users
         SET salt = $1, kdf_params = $2::jsonb, auth_hash = $3, wrapped_vault_key = $4
         WHERE id = $5`,
        [
          data.newSalt,
          JSON.stringify(data.newKdfParams),
          newAuthHash,
          data.newWrappedVaultKey,
          session.userId
        ]
      );
      await tx.query('DELETE FROM sessions WHERE user_id = $1', [session.userId]);
      return createSession(tx, session.userId, config);
    });

    setSessionCookie(reply, freshToken, config);
    return reply.send({ ok: true });
  });

  app.post('/auth/recovery/start', async (req, reply) => {
    const parsed = recoveryStartRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid recovery request' });
    }
    const { email, recoveryAuth } = parsed.data;
    if (!checkLimit(req, reply, 'recovery', config.rateLimits.recovery, email)) return;

    const res = await db.query<
      Pick<UserRow, 'id' | 'recovery_auth_hash' | 'recovery_wrapped_key'>
    >(
      'SELECT id, recovery_auth_hash, recovery_wrapped_key FROM users WHERE email = $1',
      [email]
    );
    const user = res.rows[0];
    if (!user) {
      await dummyVerifyAuthSecret(recoveryAuth, argonOpts);
      return reply.code(401).send({ error: 'Invalid recovery credentials' });
    }

    const ok = await verifyAuthSecret(user.recovery_auth_hash, recoveryAuth);
    if (!ok) {
      return reply.code(401).send({ error: 'Invalid recovery credentials' });
    }

    const recoveryToken = randomTokenHex(32);
    const tokenHash = sha256HexNode(recoveryToken);
    const expiresAt = new Date(Date.now() + RECOVERY_TOKEN_TTL_MS);

    await db.query(
      `INSERT INTO recovery_tokens (token_hash, user_id, expires_at)
       VALUES ($1, $2, $3)`,
      [tokenHash, user.id, expiresAt.toISOString()]
    );

    return reply.send({
      recoveryToken,
      userId: user.id,
      recoveryWrappedKey: user.recovery_wrapped_key
    });
  });

  app.post('/auth/recovery/finish', async (req, reply) => {
    const parsed = recoveryFinishRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid recovery completion payload' });
    }
    const data = parsed.data;
    if (!checkLimit(req, reply, 'recovery', config.rateLimits.recovery)) return;

    const tokenHash = sha256HexNode(data.recoveryToken);
    const [newAuthHash, newRecoveryAuthHash] = await Promise.all([
      hashAuthSecret(data.newAuthKey, argonOpts),
      hashAuthSecret(data.newRecoveryAuth, argonOpts)
    ]);

    const updated = await db.transaction(async (tx) => {
      const tokRes = await tx.query<{ user_id: string; expires_at: string | Date }>(
        `DELETE FROM recovery_tokens
         WHERE token_hash = $1
         RETURNING user_id, expires_at`,
        [tokenHash]
      );
      const tok = tokRes.rows[0];
      if (!tok || Date.now() > new Date(tok.expires_at).getTime()) {
        return false;
      }

      await tx.query(
        `UPDATE users
         SET salt = $1,
             kdf_params = $2::jsonb,
             auth_hash = $3,
             wrapped_vault_key = $4,
             recovery_wrapped_key = $5,
             recovery_auth_hash = $6
         WHERE id = $7`,
        [
          data.newSalt,
          JSON.stringify(data.newKdfParams),
          newAuthHash,
          data.newWrappedVaultKey,
          data.newRecoveryWrappedKey,
          newRecoveryAuthHash,
          tok.user_id
        ]
      );
      await tx.query('DELETE FROM sessions WHERE user_id = $1', [tok.user_id]);
      await tx.query('DELETE FROM recovery_tokens WHERE user_id = $1', [tok.user_id]);
      return true;
    });

    if (!updated) {
      return reply.code(401).send({ error: 'Invalid or expired recovery token' });
    }

    clearSessionCookie(reply, config);
    return reply.send({ ok: true });
  });
}
