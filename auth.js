/**
 * REALITY RUSH — Cryptographic Identity Authentication, Signed Tokens,
 * Origin Validation, and Per-IP Connection Guard.
 */
import crypto from 'node:crypto';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HEX64_REGEX = /^[0-9a-f]{64}$/i;
const AUTH_TIMESTAMP_SKEW_MS = 30_000;

export function isValidUuid(value) {
  return typeof value === 'string' && UUID_REGEX.test(value);
}

export function isValidSha256Hex(value) {
  return typeof value === 'string' && HEX64_REGEX.test(value);
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function generateAuthChallenge() {
  return {
    nonce: crypto.randomBytes(24).toString('hex'),
    issuedAt: Date.now(),
    consumed: false,
  };
}

/**
 * Computes HMAC-SHA256 proof binding playerId + server nonce + timestamp
 * using the player's SHA-256 secret_token_hash as the HMAC key.
 * Raw secret_token is never transmitted over WebSocket.
 */
export function computeAuthProof(tokenHash, playerId, nonce, timestamp) {
  const message = `rr-ws-auth-v1:${playerId}:${nonce}:${timestamp}`;
  return crypto.createHmac('sha256', String(tokenHash).toLowerCase()).update(message).digest('hex');
}

export function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length || a.length === 0) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a.toLowerCase(), 'utf8'), Buffer.from(b.toLowerCase(), 'utf8'));
  } catch {
    return false;
  }
}

export function verifyAuthProof({ playerId, nonce, timestamp, authProof, expectedTokenHash, nowMs = Date.now() }) {
  if (!isValidUuid(playerId)) {
    return { ok: false, code: 'INVALID_PLAYER_ID', error: 'A valid UUID playerId is required.' };
  }
  if (!isValidSha256Hex(expectedTokenHash)) {
    return { ok: false, code: 'INVALID_KEY', error: 'Invalid player identity credential.' };
  }
  if (typeof nonce !== 'string' || nonce.length < 16) {
    return { ok: false, code: 'INVALID_NONCE', error: 'Invalid authentication challenge nonce.' };
  }
  if (!Number.isFinite(timestamp) || Math.abs(nowMs - timestamp) > AUTH_TIMESTAMP_SKEW_MS) {
    return { ok: false, code: 'EXPIRED_PROOF', error: 'Authentication proof timestamp expired.' };
  }
  if (!isValidSha256Hex(authProof)) {
    return { ok: false, code: 'MISSING_PROOF', error: 'Cryptographic identity proof is required.' };
  }

  const expectedProof = computeAuthProof(expectedTokenHash, playerId, nonce, timestamp);
  if (!timingSafeHexEqual(authProof, expectedProof)) {
    return { ok: false, code: 'IMPERSONATION_REJECTED', error: 'Player identity proof verification failed.' };
  }
  return { ok: true };
}

/**
 * Compact HMAC-SHA256 signed token (prefix.base64url(payload).base64url(sig)).
 */
export function signToken(payload, secret, prefix = 'rrt1') {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`${prefix}.${body}`).digest('base64url');
  return `${prefix}.${body}.${sig}`;
}

export function verifyToken(token, secret, expectedPrefix = 'rrt1', nowMs = Date.now()) {
  if (typeof token !== 'string') return { ok: false, error: 'Missing token.' };
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, error: 'Malformed token.' };
  const [prefix, body, sig] = parts;
  if (prefix !== expectedPrefix) return { ok: false, error: 'Invalid token type.' };

  const expectedSig = crypto.createHmac('sha256', secret).update(`${prefix}.${body}`).digest('base64url');
  if (sig.length !== expectedSig.length) return { ok: false, error: 'Invalid token signature.' };
  if (!crypto.timingSafeEqual(Buffer.from(sig, 'utf8'), Buffer.from(expectedSig, 'utf8'))) {
    return { ok: false, error: 'Invalid token signature.' };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, error: 'Corrupted token payload.' };
  }
  if (!payload || typeof payload !== 'object') return { ok: false, error: 'Invalid token payload.' };
  if (typeof payload.exp === 'number' && payload.exp < nowMs) {
    return { ok: false, error: 'Token expired.' };
  }
  return { ok: true, payload };
}

/**
 * Parses comma-separated ALLOWED_ORIGINS into a normalized Set.
 */
export function parseAllowedOrigins(raw) {
  const set = new Set();
  if (!raw || typeof raw !== 'string') return set;
  for (const part of raw.split(',')) {
    const trimmed = part.trim().replace(/\/+$/, '');
    if (trimmed) set.add(trimmed);
  }
  return set;
}

/**
 * Strict Origin validator for HTTP CORS and WebSocket upgrades.
 * - If ALLOWED_ORIGINS contains explicit origins, ONLY those origins are allowed.
 * - In production, missing Origin or wildcard '*' is rejected unless explicitly allowed.
 * - In non-production with no ALLOWED_ORIGINS set, localhost / 127.0.0.1 origins are permitted.
 */
export function isOriginAllowed(originHeader, allowedOrigins, { isProduction = false } = {}) {
  const origin = typeof originHeader === 'string' ? originHeader.trim().replace(/\/+$/, '') : '';

  if (allowedOrigins && allowedOrigins.size > 0 && !allowedOrigins.has('*')) {
    if (!origin) return false;
    return allowedOrigins.has(origin);
  }

  if (isProduction) {
    // Fail-closed in production when ALLOWED_ORIGINS is unset or wildcard
    return false;
  }

  // Non-production local development convenience
  if (!origin) return true;
  return /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(origin);
}

/**
 * Extracts client IP address, respecting TRUST_PROXY only when explicitly enabled.
 */
export function getClientIp(req, trustProxy = false) {
  if (trustProxy) {
    const forwarded = req.headers?.['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim()) {
      return forwarded.split(',')[0].trim();
    }
  }
  return req.socket?.remoteAddress || 'unknown';
}

/**
 * Tracks active WebSocket connections per IP, global connection cap,
 * and per-IP handshake rate limits.
 */
export class ConnectionGuard {
  constructor({ maxPerIp = 8, maxTotal = 500, maxHandshakesPerMin = 40 } = {}) {
    this.maxPerIp = maxPerIp;
    this.maxTotal = maxTotal;
    this.maxHandshakesPerMin = maxHandshakesPerMin;
    this.activeByIp = new Map();
    this.totalActive = 0;
    this.handshakeWindows = new Map(); // ip -> { startMs, count }
  }

  tryAcquire(ip, nowMs = Date.now()) {
    // Handshake rate limit per IP
    let win = this.handshakeWindows.get(ip);
    if (!win || nowMs - win.startMs >= 60_000) {
      win = { startMs: nowMs, count: 0 };
      this.handshakeWindows.set(ip, win);
    }
    win.count += 1;
    if (win.count > this.maxHandshakesPerMin) {
      return { ok: false, status: 429, reason: 'Too many connection attempts from this IP.' };
    }

    if (this.totalActive >= this.maxTotal) {
      return { ok: false, status: 503, reason: 'Server connection capacity reached.' };
    }

    const currentForIp = this.activeByIp.get(ip) || 0;
    if (currentForIp >= this.maxPerIp) {
      return { ok: false, status: 429, reason: 'Per-IP connection limit exceeded.' };
    }

    this.activeByIp.set(ip, currentForIp + 1);
    this.totalActive += 1;
    return { ok: true };
  }

  release(ip) {
    const currentForIp = this.activeByIp.get(ip) || 0;
    if (currentForIp <= 1) {
      this.activeByIp.delete(ip);
    } else {
      this.activeByIp.set(ip, currentForIp - 1);
    }
    this.totalActive = Math.max(0, this.totalActive - 1);
  }

  getStats() {
    return {
      totalConnections: this.totalActive,
      uniqueIps: this.activeByIp.size,
      maxPerIp: this.maxPerIp,
      maxTotal: this.maxTotal,
    };
  }
}

/**
 * In-memory fallback identity registry for memory-only deployments (when Supabase is not configured).
 * Binds each playerId to its first verified secret_token_hash so no other client can impersonate it.
 */
export class MemoryIdentityRegistry {
  constructor() {
    this.profiles = new Map(); // playerId -> { tokenHash, nickname, discriminator, fullHandle, region, skin, division, rankedRp }
  }

  verifyOrRegister({ playerId, tokenHash, nonce, timestamp, authProof, requestedNickname, requestedDiscriminator, requestedRegion, requestedSkin }) {
    if (!isValidUuid(playerId)) {
      return { ok: false, code: 'INVALID_PLAYER_ID', error: 'A valid UUID playerId is required.' };
    }

    const existing = this.profiles.get(playerId);
    const expectedHash = existing ? existing.tokenHash : tokenHash;

    if (!isValidSha256Hex(expectedHash)) {
      return { ok: false, code: 'MISSING_CREDENTIALS', error: 'Valid player identity credentials are required.' };
    }

    const check = verifyAuthProof({
      playerId,
      nonce,
      timestamp,
      authProof,
      expectedTokenHash: expectedHash,
    });
    if (!check.ok) {
      return check;
    }

    if (existing) {
      // Allow safe profile preference updates (nickname/region), NEVER client-supplied RP or division
      if (requestedNickname) {
        existing.nickname = requestedNickname;
        existing.fullHandle = `${existing.nickname}#${existing.discriminator}`;
      }
      if (requestedRegion) {
        existing.region = requestedRegion;
      }
      return { ok: true, identity: { ...existing } };
    }

    const record = {
      playerId,
      tokenHash: expectedHash.toLowerCase(),
      nickname: requestedNickname,
      discriminator: requestedDiscriminator,
      fullHandle: `${requestedNickname}#${requestedDiscriminator}`,
      region: requestedRegion,
      skin: requestedSkin || 'vanguard',
      division: 'rookie',
      rankedRp: 100, // Authoritative server default — never trust client-supplied RP
    };
    this.profiles.set(playerId, record);
    return {
      ok: true,
      identity: {
        playerId: record.playerId,
        nickname: record.nickname,
        discriminator: record.discriminator,
        fullHandle: record.fullHandle,
        region: record.region,
        skin: record.skin,
        division: record.division,
        rankedRp: record.rankedRp,
      },
    };
  }
}
