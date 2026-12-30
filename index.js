/**
 * REALITY RUSH — Hardened Authoritative Node.js WebSocket Multiplayer Server
 * Enforces:
 *   - Strict WebSocket & HTTP Origin allowlisting (ALLOWED_ORIGINS)
 *   - Per-IP connection limits, handshake rate limits, and global connection cap
 *   - Cryptographic HMAC-SHA256 challenge-response player identity authentication
 *   - Signed single-use rotating reconnect tokens
 *   - Per-connection message rate limiting with disconnect on sustained abuse
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import {
  ConnectionGuard,
  MemoryIdentityRegistry,
  generateAuthChallenge,
  getClientIp,
  isOriginAllowed,
  isValidUuid,
  parseAllowedOrigins,
  signToken,
  verifyAuthProof,
} from './auth.js';
import { RoomManager } from './roomManager.js';
import {
  fetchAuthoritativePlayerIdentity,
  initSupabasePersistence,
  isSupabaseEnabled,
} from './supabaseClient.js';

function sanitizeHandle(raw) {
  const clean = String(raw || 'RiftRunner').replace(/[^a-zA-Z0-9 _-]/g, '').trim().slice(0, 16);
  return clean.length >= 2 ? clean : 'RiftRunner';
}

function sanitizeDiscriminator(raw) {
  const s = String(raw || '');
  return /^[0-9]{4}$/.test(s) ? s : String(crypto.randomInt(1, 9999)).padStart(4, '0');
}

function sanitizeRegion(raw) {
  return ['NA', 'EU', 'ASIA', 'LATAM', 'OCE'].includes(raw) ? raw : 'NA';
}

export function createMultiplayerServer(options = {}) {
  const isProduction = (options.nodeEnv ?? process.env.NODE_ENV) === 'production';
  const allowedOrigins = parseAllowedOrigins(options.allowedOrigins ?? process.env.ALLOWED_ORIGINS ?? '');
  const trustProxy = Boolean(options.trustProxy ?? process.env.TRUST_PROXY === 'true');
  const maxRooms = Number(options.maxRooms ?? process.env.MAX_ROOMS ?? 200);
  const maxPlayersPerRoom = Number(options.maxPlayersPerRoom ?? process.env.MAX_PLAYERS_PER_ROOM ?? 4);
  const tickRateHz = Number(options.tickRateHz ?? process.env.TICK_RATE_HZ ?? 20);
  const reconnectGraceMs = Number(options.reconnectGraceMs ?? process.env.RECONNECT_GRACE_MS ?? 20000);
  const maxMsgPerSec = Number(options.maxMsgPerSec ?? process.env.MAX_MSG_PER_SEC ?? 45);
  const authTimeoutMs = Number(options.authTimeoutMs ?? process.env.AUTH_TIMEOUT_MS ?? 10000);
  const sessionSecret =
    options.sessionSecret ||
    (process.env.WS_SESSION_SECRET && process.env.WS_SESSION_SECRET.length >= 32
      ? process.env.WS_SESSION_SECRET
      : crypto.randomBytes(32).toString('hex'));

  const connectionGuard = new ConnectionGuard({
    maxPerIp: Number(options.maxConnectionsPerIp ?? process.env.MAX_CONNECTIONS_PER_IP ?? 8),
    maxTotal: Number(options.maxTotalConnections ?? process.env.MAX_TOTAL_CONNECTIONS ?? 500),
    maxHandshakesPerMin: Number(options.maxHandshakesPerMin ?? process.env.MAX_HANDSHAKES_PER_MIN ?? 40),
  });

  const memoryRegistry = new MemoryIdentityRegistry();
  const resolveIdentity = options.resolveIdentity || (async (playerId) => {
    if (!isSupabaseEnabled()) return null;
    return fetchAuthoritativePlayerIdentity(playerId);
  });

  const rooms = new RoomManager({
    maxRooms,
    maxPlayersPerRoom,
    tickRateHz,
    reconnectGraceMs,
    sessionSecret,
  });

  const server = http.createServer((req, res) => {
    const origin = req.headers.origin;
    res.setHeader('Vary', 'Origin');
    if (origin && isOriginAllowed(origin, allowedOrigins, { isProduction })) {
      res.setHeader('Access-Control-Allow-Origin', origin);
    }
    res.setHeader('Content-Type', 'application/json');

    if (req.url === '/health') {
      res.writeHead(200);
      res.end(
        JSON.stringify({
          ok: true,
          service: 'reality-rush-mp-server',
          uptimeSec: Math.round(process.uptime()),
          supabasePersistence: isSupabaseEnabled(),
          originProtection: allowedOrigins.size > 0 || isProduction,
          connections: connectionGuard.getStats(),
          ...rooms.getStats(),
        }),
      );
      return;
    }

    if (req.url === '/stats') {
      res.writeHead(200);
      res.end(JSON.stringify({ ...rooms.getStats(), connections: connectionGuard.getStats() }));
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });

  server.on('upgrade', (req, socket, head) => {
    const origin = req.headers.origin;
    if (!isOriginAllowed(origin, allowedOrigins, { isProduction })) {
      socket.write('HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nOrigin not allowed');
      socket.destroy();
      return;
    }

    const ip = getClientIp(req, trustProxy);
    const guardRes = connectionGuard.tryAcquire(ip);
    if (!guardRes.ok) {
      const statusText = guardRes.status === 429 ? 'Too Many Requests' : 'Service Unavailable';
      socket.write(
        `HTTP/1.1 ${guardRes.status} ${statusText}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${guardRes.reason}`,
      );
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req, ip);
    });
  });

  wss.on('connection', (ws, _req, ip = 'unknown') => {
    const challenge = generateAuthChallenge();
    const client = {
      id: crypto.randomUUID(),
      ip,
      ws,
      challenge,
      identity: null,
      authenticated: false,
      roomCode: null,
      isSpectator: false,
      queueKey: null,
      msgWindowStart: Date.now(),
      msgCount: 0,
      rateLimitViolations: 0,
      released: false,
    };

    const releaseIp = () => {
      if (!client.released) {
        client.released = true;
        connectionGuard.release(client.ip);
      }
    };

    // Issue cryptographic challenge immediately upon connection
    rooms.send(client, {
      type: 'auth_challenge',
      nonce: challenge.nonce,
      serverTs: challenge.issuedAt,
    });

    // Disconnect sockets that fail to authenticate within authTimeoutMs
    const authTimer = setTimeout(() => {
      if (!client.authenticated && ws.readyState === 1) {
        rooms.send(client, { type: 'auth_failed', code: 'AUTH_TIMEOUT', message: 'Authentication timed out.' });
        ws.close(4408, 'Authentication timeout');
      }
    }, authTimeoutMs);

    ws.on('message', async (data) => {
      const now = Date.now();
      if (now - client.msgWindowStart >= 1000) {
        client.msgWindowStart = now;
        client.msgCount = 0;
      }
      client.msgCount += 1;
      if (client.msgCount > maxMsgPerSec) {
        client.rateLimitViolations += 1;
        if (client.rateLimitViolations >= 3) {
          rooms.send(client, { type: 'error', code: 'RATE_LIMITED', message: 'Message rate limit exceeded.' });
          ws.close(1008, 'Rate limit exceeded');
        }
        return;
      }

      let msg;
      try {
        msg = JSON.parse(data.toString());
      } catch {
        return;
      }
      if (!msg || typeof msg.type !== 'string') return;

      switch (msg.type) {
        case 'ping': {
          rooms.send(client, {
            type: 'pong',
            clientTs: msg.clientTs ?? now,
            serverTs: now,
          });
          break;
        }

        case 'hello': {
          if (client.challenge.consumed) {
            rooms.send(client, {
              type: 'auth_failed',
              code: 'CHALLENGE_CONSUMED',
              message: 'Authentication challenge already used. Reconnect for a new challenge.',
            });
            ws.close(4401, 'Challenge already consumed');
            return;
          }
          client.challenge.consumed = true;

          const playerId = typeof msg.playerId === 'string' ? msg.playerId.trim() : '';
          if (!isValidUuid(playerId)) {
            rooms.send(client, {
              type: 'auth_failed',
              code: 'INVALID_PLAYER_ID',
              message: 'Valid UUID playerId is required.',
            });
            ws.close(4401, 'Invalid playerId');
            return;
          }

          if (msg.nonce !== client.challenge.nonce) {
            rooms.send(client, {
              type: 'auth_failed',
              code: 'NONCE_MISMATCH',
              message: 'Authentication challenge nonce mismatch.',
            });
            ws.close(4401, 'Nonce mismatch');
            return;
          }

          const nickname = sanitizeHandle(msg.nickname);
          const discriminator = sanitizeDiscriminator(msg.discriminator);
          const region = sanitizeRegion(msg.region);
          const skin = typeof msg.skin === 'string' ? msg.skin.slice(0, 32) : 'vanguard';

          // Authoritative DB verification when Supabase is enabled (or custom resolver injected)
          const dbProfile = await resolveIdentity(playerId);
          if (dbProfile) {
            const proofRes = verifyAuthProof({
              playerId,
              nonce: client.challenge.nonce,
              timestamp: Number(msg.timestamp),
              authProof: msg.authProof,
              expectedTokenHash: dbProfile.secretTokenHash,
              nowMs: now,
            });
            if (!proofRes.ok) {
              rooms.send(client, { type: 'auth_failed', code: proofRes.code, message: proofRes.error });
              ws.close(4401, 'Authentication failed');
              return;
            }
            // Authoritative identity comes strictly from DB — never trust client RP/division/handle
            client.identity = {
              playerId: dbProfile.playerId,
              nickname: dbProfile.nickname,
              discriminator: dbProfile.discriminator,
              fullHandle: dbProfile.fullHandle,
              region: dbProfile.region,
              skin: dbProfile.skin,
              division: dbProfile.division,
              rankedRp: dbProfile.rankedRp,
            };
          } else if (isSupabaseEnabled() && !options.allowUnregisteredWhenSupabase) {
            rooms.send(client, {
              type: 'auth_failed',
              code: 'PROFILE_NOT_REGISTERED',
              message: 'Player profile must be registered via sync_arcade_profile before connecting.',
            });
            ws.close(4401, 'Profile not registered');
            return;
          } else {
            // Memory-only mode: still requires cryptographic proof-of-possession and prevents impersonation
            const memRes = memoryRegistry.verifyOrRegister({
              playerId,
              tokenHash: msg.tokenHash,
              nonce: client.challenge.nonce,
              timestamp: Number(msg.timestamp),
              authProof: msg.authProof,
              requestedNickname: nickname,
              requestedDiscriminator: discriminator,
              requestedRegion: region,
              requestedSkin: skin,
            });
            if (!memRes.ok) {
              rooms.send(client, { type: 'auth_failed', code: memRes.code, message: memRes.error });
              ws.close(4401, 'Authentication failed');
              return;
            }
            client.identity = memRes.identity;
          }

          clearTimeout(authTimer);
          client.authenticated = true;
          const sessionToken = signToken(
            { playerId: client.identity.playerId, exp: now + 1000 * 60 * 60 * 4 },
            sessionSecret,
            'rrs1',
          );

          rooms.send(client, {
            type: 'welcome',
            serverTs: now,
            tickRateHz,
            identity: client.identity,
            sessionToken,
            stats: rooms.getStats(),
          });
          break;
        }

        case 'reconnect': {
          const res = rooms.handleReconnect(client, String(msg.reconnectToken || ''));
          if (res.ok) {
            clearTimeout(authTimer);
          } else {
            rooms.send(client, { type: 'error', code: 'RECONNECT_REJECTED', message: res.error });
          }
          break;
        }

        case 'queue_matchmaking': {
          if (!client.authenticated) {
            rooms.send(client, { type: 'error', code: 'UNAUTHENTICATED', message: 'Authentication required.' });
            break;
          }
          rooms.enqueueMatchmaking(client, { mode: msg.mode, ranked: Boolean(msg.ranked) });
          break;
        }

        case 'cancel_matchmaking': {
          if (!client.authenticated) break;
          rooms.cancelMatchmaking(client);
          break;
        }

        case 'create_room': {
          if (!client.authenticated) {
            rooms.send(client, { type: 'error', code: 'UNAUTHENTICATED', message: 'Authentication required.' });
            break;
          }
          const res = rooms.createRoom(client, {
            mode: msg.mode,
            ranked: Boolean(msg.ranked),
            isPrivate: msg.isPrivate !== false,
            biome: msg.biome,
          });
          if (res.ok) {
            rooms.send(client, {
              type: 'room_joined',
              roomCode: res.room.code,
              reconnectToken: res.reconnectToken,
              spectator: false,
            });
          } else {
            rooms.send(client, { type: 'error', message: res.error });
          }
          break;
        }

        case 'join_room': {
          if (!client.authenticated) {
            rooms.send(client, { type: 'error', code: 'UNAUTHENTICATED', message: 'Authentication required.' });
            break;
          }
          const res = rooms.joinRoom(client, msg.roomCode, { asSpectator: Boolean(msg.spectator) });
          if (res.ok) {
            rooms.send(client, {
              type: 'room_joined',
              roomCode: res.room.code,
              reconnectToken: res.reconnectToken || '',
              spectator: Boolean(res.spectator),
            });
          } else {
            rooms.send(client, { type: 'error', message: res.error });
          }
          break;
        }

        case 'leave_room': {
          if (!client.authenticated) break;
          rooms.leaveCurrentRoom(client);
          rooms.send(client, { type: 'room_left' });
          break;
        }

        case 'set_ready': {
          if (!client.authenticated) break;
          rooms.setReady(client, Boolean(msg.ready));
          break;
        }

        case 'start_match': {
          if (!client.authenticated) {
            rooms.send(client, { type: 'error', code: 'UNAUTHENTICATED', message: 'Authentication required.' });
            break;
          }
          const res = rooms.requestStartMatch(client);
          if (!res.ok) {
            rooms.send(client, { type: 'error', message: res.error });
          }
          break;
        }

        case 'player_state': {
          if (!client.authenticated) {
            rooms.send(client, { type: 'error', code: 'UNAUTHENTICATED', message: 'Authentication required.' });
            break;
          }
          rooms.handlePlayerState(client, msg.state || {});
          break;
        }

        case 'match_event': {
          if (!client.authenticated) {
            rooms.send(client, { type: 'error', code: 'UNAUTHENTICATED', message: 'Authentication required.' });
            break;
          }
          rooms.handleMatchEvent(client, msg);
          break;
        }

        case 'request_rematch': {
          if (!client.authenticated) break;
          rooms.requestRematch(client);
          break;
        }

        default:
          break;
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      rooms.handleDisconnect(client);
      releaseIp();
    });

    ws.on('error', () => {
      clearTimeout(authTimer);
      rooms.handleDisconnect(client);
      releaseIp();
    });
  });

  return {
    server,
    wss,
    rooms,
    connectionGuard,
    sessionSecret,
    async listen(port = Number(process.env.PORT || 8080)) {
      rooms.startTickLoop();
      return new Promise((resolve) => {
        server.listen(port, () => {
          const addr = server.address();
          resolve(typeof addr === 'object' && addr ? addr.port : port);
        });
      });
    },
    async close() {
      rooms.stopTickLoop();
      for (const client of wss.clients) {
        try {
          client.terminate();
        } catch {
          // Ignore
        }
      }
      await new Promise((resolve) => wss.close(() => resolve()));
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const isProd = process.env.NODE_ENV === 'production';
  const configuredOrigins = parseAllowedOrigins(process.env.ALLOWED_ORIGINS || '');
  if (isProd && (configuredOrigins.size === 0 || configuredOrigins.has('*'))) {
    console.warn(
      '[REALITY RUSH MP] WARNING: NODE_ENV=production without explicit ALLOWED_ORIGINS. All WebSocket connections will be rejected until ALLOWED_ORIGINS is configured.',
    );
  }
  if (isProd && (!process.env.WS_SESSION_SECRET || process.env.WS_SESSION_SECRET.length < 32)) {
    console.warn(
      '[REALITY RUSH MP] WARNING: WS_SESSION_SECRET is not set (or <32 chars); using ephemeral per-process secret.',
    );
  }

  const instance = createMultiplayerServer();
  const start = async () => {
    await initSupabasePersistence();
    const port = await instance.listen(Number(process.env.PORT || 8080));
    console.log(`[REALITY RUSH MP] Hardened WebSocket server listening on port ${port}`);
  };
  const shutdown = () => {
    console.log('[REALITY RUSH MP] Shutting down gracefully...');
    void instance.close().then(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  void start();
}
