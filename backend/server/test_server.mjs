/**
 * REALITY RUSH — Comprehensive Pre-Deployment Security & Server Verification Suite
 *
 * Tests:
 *   1. Anti-cheat & unauthorized score submission rejection
 *   2. Cryptographic WS identity authentication & impersonation rejection
 *   3. Signed single-use rotating reconnect tokens & hijack rejection
 *   4. Strict Origin allowlisting & per-IP connection limits (live local WS server)
 *   5. SQL migration security assertions (verified leaderboards, moderation bypass,
 *      progression/RP/cosmetic tampering, RLS & RPC grants)
 *   6. Full RoomManager match lifecycle, spectator sync, reconnect, and rematch
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';
import { createAntiCheatTracker, validateFinalMatchResult, validatePlayerStateUpdate } from './antiCheat.js';
import {
  ConnectionGuard,
  computeAuthProof,
  isOriginAllowed,
  parseAllowedOrigins,
  sha256Hex,
  signToken,
  verifyToken,
} from './auth.js';
import { createMultiplayerServer } from './index.js';
import { RoomManager } from './roomManager.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.resolve(__dirname, '../supabase/migrations');

let passedCount = 0;
async function runTest(name, fn) {
  await fn();
  passedCount += 1;
  console.log(`  [PASS] ${name}`);
}

function makeMockClient(playerId, nickname, discriminator, region = 'NA', authenticated = true) {
  const sent = [];
  return {
    id: playerId,
    authenticated,
    roomCode: null,
    isSpectator: false,
    queueKey: null,
    identity: {
      playerId,
      nickname,
      discriminator,
      fullHandle: `${nickname}#${discriminator}`,
      region,
      skin: 'vanguard',
      division: 'rookie',
      rankedRp: 100,
    },
    ws: {
      readyState: 1,
      send(raw) {
        sent.push(JSON.parse(raw));
      },
    },
    sent,
  };
}

function connectWs(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    const queue = [];
    const waiters = [];

    ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString());
      if (waiters.length > 0) {
        const w = waiters.shift();
        w(msg);
      } else {
        queue.push(msg);
      }
    });

    const nextMsg = (timeoutMs = 3000) =>
      new Promise((res, rej) => {
        if (queue.length > 0) return res(queue.shift());
        const t = setTimeout(() => rej(new Error('Timed out waiting for WS message')), timeoutMs);
        waiters.push((m) => {
          clearTimeout(t);
          res(m);
        });
      });

    ws.once('open', () => resolve({ ws, nextMsg }));
    ws.once('unexpected-response', (_req, res) => {
      reject(Object.assign(new Error(`HTTP ${res.statusCode}`), { statusCode: res.statusCode }));
    });
    ws.once('error', (err) => reject(err));
  });
}

async function authenticateWsClient(url, { origin, playerId, secretToken, nickname, discriminator, region = 'NA', extra = {} }) {
  const { ws, nextMsg } = await connectWs(url, origin ? { Origin: origin } : {});
  const challenge = await nextMsg();
  assert.equal(challenge.type, 'auth_challenge');
  assert.ok(typeof challenge.nonce === 'string' && challenge.nonce.length >= 32);

  const tokenHash = sha256Hex(secretToken);
  const timestamp = Date.now();
  const authProof = computeAuthProof(tokenHash, playerId, challenge.nonce, timestamp);

  ws.send(
    JSON.stringify({
      type: 'hello',
      playerId,
      nickname,
      discriminator,
      region,
      nonce: challenge.nonce,
      timestamp,
      tokenHash,
      authProof,
      ...extra,
    }),
  );

  const reply = await nextMsg();
  return { ws, nextMsg, challenge, reply, tokenHash, authProof, timestamp };
}

console.log('Running REALITY RUSH Security & Server Verification Suite...\n');

// ============================================================================
// 1. SQL MIGRATION SECURITY AUDITS
// ============================================================================
await runTest('SQL: No anon/authenticated permission to insert verified leaderboard scores', () => {
  const sql001 = fs.readFileSync(path.join(MIGRATIONS_DIR, '001_initial_schema.sql'), 'utf8');
  const sql002 = fs.readFileSync(path.join(MIGRATIONS_DIR, '002_rls_and_functions.sql'), 'utf8');
  const sql003 = fs.readFileSync(path.join(MIGRATIONS_DIR, '003_security_hardening.sql'), 'utf8');

  assert.doesNotMatch(sql001, /verified\s+BOOLEAN\s+NOT\s+NULL\s+DEFAULT\s+true/i, 'verified must default to false');
  assert.doesNotMatch(
    sql002,
    /CREATE\s+POLICY[\s\S]*?ON\s+public\.leaderboard_entries\s+FOR\s+INSERT/i,
    'Direct INSERT policy on leaderboard_entries must not exist',
  );
  assert.match(sql002, /REVOKE\s+INSERT,\s*UPDATE,\s*DELETE\s+ON\s+public\.leaderboard_entries\s+FROM\s+anon,\s*authenticated/i);
  assert.match(sql002, /REVOKE\s+INSERT,\s*UPDATE,\s*DELETE\s+ON\s+public\.tournament_entries\s+FROM\s+anon,\s*authenticated/i);
  assert.match(sql002, /CREATE\s+OR\s+REPLACE\s+FUNCTION\s+public\.submit_solo_score[\s\S]*?false\s*--\s*ALWAYS unverified/i);
  assert.match(
    sql002,
    /REVOKE\s+ALL\s+ON\s+FUNCTION\s+public\.server_record_verified_score[\s\S]*?FROM\s+PUBLIC,\s*anon,\s*authenticated/i,
  );
  assert.match(sql002, /GRANT\s+EXECUTE\s+ON\s+FUNCTION\s+public\.server_record_verified_score[\s\S]*?TO\s+service_role/i);
  assert.match(sql003, /DROP\s+POLICY\s+IF\s+EXISTS\s+"Public insert verified leaderboard entries"/i);
});

await runTest('SQL: Prevent anonymous community level moderation bypass (must default to pending)', () => {
  const sql001 = fs.readFileSync(path.join(MIGRATIONS_DIR, '001_initial_schema.sql'), 'utf8');
  const sql002 = fs.readFileSync(path.join(MIGRATIONS_DIR, '002_rls_and_functions.sql'), 'utf8');
  const sql003 = fs.readFileSync(path.join(MIGRATIONS_DIR, '003_security_hardening.sql'), 'utf8');

  assert.match(sql001, /moderation_status\s+TEXT\s+NOT\s+NULL\s+DEFAULT\s+'pending'/i);
  assert.doesNotMatch(
    sql002,
    /CREATE\s+POLICY[\s\S]*?ON\s+public\.community_levels\s+FOR\s+INSERT/i,
    'Direct INSERT policy on community_levels must not exist',
  );
  assert.match(sql002, /REVOKE\s+INSERT,\s*UPDATE,\s*DELETE\s+ON\s+public\.community_levels\s+FROM\s+anon,\s*authenticated/i);
  assert.match(sql002, /CREATE\s+OR\s+REPLACE\s+FUNCTION\s+public\.submit_community_level[\s\S]*?'pending'/i);
  assert.match(
    sql002,
    /REVOKE\s+ALL\s+ON\s+FUNCTION\s+public\.moderate_community_level[\s\S]*?FROM\s+PUBLIC,\s*anon,\s*authenticated/i,
  );
  assert.match(sql002, /GRANT\s+EXECUTE\s+ON\s+FUNCTION\s+public\.moderate_community_level[\s\S]*?TO\s+service_role/i);
  assert.match(sql003, /ALTER\s+COLUMN\s+moderation_status\s+SET\s+DEFAULT\s+'pending'/i);
});

await runTest('SQL: Prevent client-side tampering of progression, RP, achievements & cosmetics', () => {
  const sql002 = fs.readFileSync(path.join(MIGRATIONS_DIR, '002_rls_and_functions.sql'), 'utf8');

  // Extract sync_arcade_profile function body
  const syncMatch = sql002.match(/CREATE\s+OR\s+REPLACE\s+FUNCTION\s+public\.sync_arcade_profile[\s\S]*?\$\$;/i);
  assert.ok(syncMatch, 'sync_arcade_profile function must exist');
  const syncBody = syncMatch[0];

  assert.doesNotMatch(syncBody, /ranked_rp\s*=/i, 'sync_arcade_profile must NOT allow client ranked_rp updates');
  assert.doesNotMatch(syncBody, /peak_rp\s*=/i, 'sync_arcade_profile must NOT allow client peak_rp updates');
  assert.doesNotMatch(syncBody, /shards\s*=/i, 'sync_arcade_profile must NOT allow client shards updates');
  assert.doesNotMatch(syncBody, /unlocked_skins\s*=/i, 'sync_arcade_profile must NOT allow client unlocked_skins updates');
  assert.doesNotMatch(syncBody, /unlocked_achievements\s*=/i, 'sync_arcade_profile must NOT allow client unlocked_achievements updates');
  assert.match(syncBody, /v_prog\.unlocked_skins\s*\?\s*v_req_skin/i, 'equipped_skin must be verified against unlocked_skins');

  assert.match(sql002, /REVOKE\s+SELECT,\s*INSERT,\s*UPDATE,\s*DELETE\s+ON\s+public\.player_progression\s+FROM\s+anon,\s*authenticated/i);
  assert.match(
    sql002,
    /GRANT\s+EXECUTE\s+ON\s+FUNCTION\s+public\.server_apply_match_progression[\s\S]*?TO\s+service_role/i,
  );
  assert.match(
    sql002,
    /GRANT\s+EXECUTE\s+ON\s+FUNCTION\s+public\.server_grant_cosmetic_or_achievement[\s\S]*?TO\s+service_role/i,
  );
});

// ============================================================================
// 2. ANTI-CHEAT & UNAUTHORIZED SCORE REJECTION TESTS
// ============================================================================
await runTest('Anti-cheat: Clamps teleportation, disqualifies cheaters, rejects impossible scores', () => {
  const tracker = createAntiCheatTracker();
  const t0 = 10000;
  const r1 = validatePlayerStateUpdate(tracker, { x: 0, y: 0, lane: 0, distance: 10, score: 150, alive: true }, t0);
  assert.equal(r1.valid, true);
  assert.equal(r1.disqualified, false);

  const r2 = validatePlayerStateUpdate(
    tracker,
    { x: 0, y: 0, lane: 0, distance: 9500, score: 500000, alive: true },
    t0 + 50,
  );
  assert.equal(r2.strikeAdded, true);
  assert.ok(r2.clampedState.distance < 100);

  const okFinal = validateFinalMatchResult({
    score: 12000,
    distance: 650,
    survivalSec: 42,
    perfectDodges: 8,
    shiftsSurvived: 3,
  });
  assert.equal(okFinal.verified, true);

  const badFinal = validateFinalMatchResult({
    score: 999999,
    distance: 100,
    survivalSec: 0.2,
    perfectDodges: 0,
    shiftsSurvived: 0,
  });
  assert.equal(badFinal.verified, false);
});

// ============================================================================
// 3. ORIGIN VALIDATION & CONNECTION GUARD UNIT TESTS
// ============================================================================
await runTest('Security: Origin allowlist fail-closed in production and ConnectionGuard caps', () => {
  const allow = parseAllowedOrigins('https://game.example.com, https://play.example.com/');
  assert.equal(isOriginAllowed('https://game.example.com', allow, { isProduction: true }), true);
  assert.equal(isOriginAllowed('https://evil.example.com', allow, { isProduction: true }), false);
  assert.equal(isOriginAllowed('', allow, { isProduction: true }), false);
  assert.equal(isOriginAllowed('https://any.example.com', parseAllowedOrigins('*'), { isProduction: true }), false);

  const guard = new ConnectionGuard({ maxPerIp: 2, maxTotal: 3, maxHandshakesPerMin: 10 });
  assert.equal(guard.tryAcquire('10.0.0.1').ok, true);
  assert.equal(guard.tryAcquire('10.0.0.1').ok, true);
  assert.equal(guard.tryAcquire('10.0.0.1').status, 429);
  guard.release('10.0.0.1');
  assert.equal(guard.tryAcquire('10.0.0.1').ok, true);

  // Token tamper check
  const secret = 'a'.repeat(64);
  const tok = signToken({ playerId: 'p1', exp: Date.now() + 5000 }, secret, 'rrr1');
  assert.equal(verifyToken(tok, secret, 'rrr1').ok, true);
  assert.equal(verifyToken(`${tok}tamper`, secret, 'rrr1').ok, false);
});

// ============================================================================
// 4. LIVE LOCALHOST WEBSOCKET SERVER SECURITY INTEGRATION TESTS
// ============================================================================
const ALLOWED_ORIGIN = 'https://allowed.realityrush.test';
const P1_ID = '11111111-1111-4111-8111-111111111111';
const P1_SECRET = 'super-secret-player-one-token-32bytes!!';
const P2_ID = '22222222-2222-4222-8222-222222222222';
const P2_SECRET = 'super-secret-player-two-token-32bytes!!';

// Simulated authoritative DB resolver for P1 (proves server ignores forged RP/nickname)
const authoritativeProfiles = new Map([
  [
    P1_ID,
    {
      playerId: P1_ID,
      nickname: 'Nova',
      discriminator: '1042',
      fullHandle: 'Nova#1042',
      region: 'NA',
      secretTokenHash: sha256Hex(P1_SECRET),
      skin: 'vanguard',
      division: 'challenger',
      rankedRp: 520,
    },
  ],
]);

const srv = createMultiplayerServer({
  nodeEnv: 'production',
  allowedOrigins: ALLOWED_ORIGIN,
  maxConnectionsPerIp: 3,
  maxTotalConnections: 20,
  maxHandshakesPerMin: 100,
  authTimeoutMs: 5000,
  allowUnregisteredWhenSupabase: true,
  resolveIdentity: async (pid) => authoritativeProfiles.get(pid) || null,
});

const port = await srv.listen(0);
const wsUrl = `ws://127.0.0.1:${port}`;

try {
  await runTest('WS Origin: Rejects unauthorized Origin and missing Origin in production (HTTP 403)', async () => {
    await assert.rejects(
      () => connectWs(wsUrl, { Origin: 'https://evil-phishing.test' }),
      (err) => err.statusCode === 403,
    );
    await assert.rejects(
      () => connectWs(wsUrl, {}),
      (err) => err.statusCode === 403,
    );
  });

  await runTest('WS Auth: Rejects unauthenticated commands & client-supplied playerId without proof', async () => {
    const { ws, nextMsg } = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    const challenge = await nextMsg();
    assert.equal(challenge.type, 'auth_challenge');

    // Attempt to create a room before authenticating
    ws.send(JSON.stringify({ type: 'create_room', mode: 'online_survival' }));
    const err1 = await nextMsg();
    assert.equal(err1.type, 'error');
    assert.equal(err1.code, 'UNAUTHENTICATED');

    // Attempt unauthenticated player_state injection
    ws.send(JSON.stringify({ type: 'player_state', state: { score: 999999, distance: 5000 } }));
    const err2 = await nextMsg();
    assert.equal(err2.type, 'error');
    assert.equal(err2.code, 'UNAUTHENTICATED');

    // Attempt naive hello with only playerId + nickname (no cryptographic proof)
    ws.send(
      JSON.stringify({
        type: 'hello',
        playerId: P1_ID,
        nickname: 'Nova',
        discriminator: '1042',
        nonce: challenge.nonce,
        timestamp: Date.now(),
      }),
    );
    const failed = await nextMsg();
    assert.equal(failed.type, 'auth_failed');
    ws.close();
    await new Promise((r) => setTimeout(r, 30));
  });

  await runTest('WS Identity: Rejects impersonation of Player 1 & ignores forged RP/division', async () => {
    // 1. Legitimate Player 1 connects and tries to forge rankedRp = 99999 & nickname = Admin
    const legit = await authenticateWsClient(wsUrl, {
      origin: ALLOWED_ORIGIN,
      playerId: P1_ID,
      secretToken: P1_SECRET,
      nickname: 'FORGED_ADMIN',
      discriminator: '0000',
      extra: { rankedRp: 99999, division: 'reality_legend' },
    });
    assert.equal(legit.reply.type, 'welcome');
    assert.equal(legit.reply.identity.fullHandle, 'Nova#1042', 'Must use authoritative DB handle');
    assert.equal(legit.reply.identity.rankedRp, 520, 'Must ignore client-supplied rankedRp');
    assert.equal(legit.reply.identity.division, 'challenger', 'Must ignore client-supplied division');

    // 2. Attacker tries to impersonate Player 1 with a wrong secret token
    const impersonator = await authenticateWsClient(wsUrl, {
      origin: ALLOWED_ORIGIN,
      playerId: P1_ID,
      secretToken: 'wrong-attacker-secret-token-32bytes!!',
      nickname: 'Nova',
      discriminator: '1042',
    });
    assert.equal(impersonator.reply.type, 'auth_failed');
    assert.equal(impersonator.reply.code, 'IMPERSONATION_REJECTED');
    impersonator.ws.close();

    // 3. Attacker tries to replay Player 1's valid authProof on a fresh socket (nonce mismatch)
    const replayConn = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    await replayConn.nextMsg(); // fresh challenge with different nonce
    replayConn.ws.send(
      JSON.stringify({
        type: 'hello',
        playerId: P1_ID,
        nickname: 'Nova',
        discriminator: '1042',
        nonce: legit.challenge.nonce, // stale nonce
        timestamp: legit.timestamp,
        tokenHash: legit.tokenHash,
        authProof: legit.authProof,
      }),
    );
    const replayReply = await replayConn.nextMsg();
    assert.equal(replayReply.type, 'auth_failed');
    assert.equal(replayReply.code, 'NONCE_MISMATCH');
    replayConn.ws.close();

    legit.ws.close();
    await new Promise((r) => setTimeout(r, 40));
  });

  await runTest('WS Connection Limit: Enforces per-IP concurrent connection cap (HTTP 429)', async () => {
    const c1 = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    const c2 = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    const c3 = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });

    // 4th concurrent connection from 127.0.0.1 must be rejected with 429
    await assert.rejects(
      () => connectWs(wsUrl, { Origin: ALLOWED_ORIGIN }),
      (err) => err.statusCode === 429,
    );

    c1.ws.close();
    c2.ws.close();
    c3.ws.close();
    await new Promise((r) => setTimeout(r, 40));
  });

  await runTest('WS Reconnect: Signed single-use token rotation & hijack/replay rejection', async () => {
    const p1 = await authenticateWsClient(wsUrl, {
      origin: ALLOWED_ORIGIN,
      playerId: P1_ID,
      secretToken: P1_SECRET,
      nickname: 'Nova',
      discriminator: '1042',
    });
    assert.equal(p1.reply.type, 'welcome');

    const p2 = await authenticateWsClient(wsUrl, {
      origin: ALLOWED_ORIGIN,
      playerId: P2_ID,
      secretToken: P2_SECRET,
      nickname: 'Flux',
      discriminator: '9918',
    });
    assert.equal(p2.reply.type, 'welcome');
    assert.equal(p2.reply.identity.rankedRp, 100, 'Memory-mode identity must enforce default RP=100');

    // P1 creates room, P2 joins, match starts
    p1.ws.send(JSON.stringify({ type: 'create_room', mode: 'online_survival', ranked: true }));
    const m1 = await p1.nextMsg();
    const roomJoined = m1.type === 'room_joined' ? m1 : await p1.nextMsg();
    assert.equal(roomJoined.type, 'room_joined');
    const roomCode = roomJoined.roomCode;

    p2.ws.send(JSON.stringify({ type: 'join_room', roomCode }));
    let p2Join = await p2.nextMsg();
    while (p2Join.type !== 'room_joined') p2Join = await p2.nextMsg();
    const origReconnectToken = p2Join.reconnectToken;
    assert.ok(origReconnectToken.startsWith('rrr1.'));

    // Start match directly via RoomManager for deterministic test timing
    const room = srv.rooms.rooms.get(roomCode);
    srv.rooms.beginMatch(room);
    await new Promise((r) => setTimeout(r, 30));

    // P2 disconnects mid-match
    p2.ws.close();
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(room.players.get(P2_ID).connected, false);

    // Attacker tries forged reconnect token -> REJECTED
    const attacker = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    await attacker.nextMsg(); // auth_challenge
    attacker.ws.send(JSON.stringify({ type: 'reconnect', reconnectToken: `${origReconnectToken}evil` }));
    const atkRes = await attacker.nextMsg();
    assert.equal(atkRes.type, 'error');
    assert.equal(atkRes.code, 'RECONNECT_REJECTED');
    attacker.ws.close();

    // Legitimate P2 reconnects with valid signed token -> SUCCEEDS & rotates token
    const p2Rec = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    await p2Rec.nextMsg(); // auth_challenge
    p2Rec.ws.send(JSON.stringify({ type: 'reconnect', reconnectToken: origReconnectToken }));
    const recMsg = await p2Rec.nextMsg();
    assert.equal(recMsg.type, 'room_reconnected');
    assert.ok(recMsg.reconnectToken.startsWith('rrr1.'));
    assert.notEqual(recMsg.reconnectToken, origReconnectToken, 'Reconnect token must rotate on use');
    assert.equal(room.players.get(P2_ID).connected, true);

    // Replaying the OLD reconnect token must be REJECTED
    const replay = await connectWs(wsUrl, { Origin: ALLOWED_ORIGIN });
    await replay.nextMsg(); // auth_challenge
    replay.ws.send(JSON.stringify({ type: 'reconnect', reconnectToken: origReconnectToken }));
    const replayRes = await replay.nextMsg();
    assert.equal(replayRes.type, 'error');
    assert.equal(replayRes.code, 'RECONNECT_REJECTED');

    replay.ws.close();
    p2Rec.ws.close();
    p1.ws.close();
    await new Promise((r) => setTimeout(r, 40));
  });
} finally {
  await srv.close();
}

// ============================================================================
// 5. ROOM MANAGER FULL LIFECYCLE UNIT TEST
// ============================================================================
await runTest('RoomManager: Match lifecycle, spectator snapshots, ranked results & rematch', () => {
  const mgr = new RoomManager({ maxRooms: 10, maxPlayersPerRoom: 4, tickRateHz: 20, reconnectGraceMs: 15000 });
  const p1 = makeMockClient(P1_ID, 'Nova', '1042');
  const p2 = makeMockClient(P2_ID, 'Nova', '9918');
  const spec = makeMockClient('33333333-3333-4333-8333-333333333333', 'Watcher', '0007');
  const unauth = makeMockClient('44444444-4444-4444-8444-444444444444', 'Anon', '0001', 'NA', false);

  assert.equal(mgr.createRoom(unauth).ok, false, 'Unauthenticated client cannot create room');

  const created = mgr.createRoom(p1, { mode: 'online_survival', ranked: true, isPrivate: true });
  assert.equal(created.ok, true);
  assert.ok(created.reconnectToken.startsWith('rrr1.'));

  const joined = mgr.joinRoom(p2, created.room.code);
  assert.equal(joined.ok, true);
  assert.equal(mgr.joinRoom(spec, created.room.code, { asSpectator: true }).ok, true);

  mgr.setReady(p1, true);
  mgr.setReady(p2, true);
  mgr.beginMatch(created.room);

  mgr.handlePlayerState(p1, { x: 0, y: 1.2, lane: 0, distance: 45, score: 900, alive: true, isJumping: true });
  mgr.handlePlayerState(p2, { x: 2.8, y: 0, lane: 1, distance: 38, score: 720, alive: true });
  mgr.tickAllRooms();

  const snapshots = spec.sent.filter((m) => m.type === 'state_snapshot');
  assert.ok(snapshots.length >= 1);
  assert.equal(snapshots[0].players.length, 2);

  mgr.handleMatchEvent(p2, { event: 'eliminated' });
  assert.equal(created.room.status, 'finished');
  const results = p1.sent.filter((m) => m.type === 'match_result');
  assert.equal(results.length, 1);
  assert.equal(results[0].winnerPlayerId, P1_ID);
  assert.ok(results[0].standings[0].rpDelta > 0);

  mgr.requestRematch(p1);
  mgr.requestRematch(p2);
  assert.equal(created.room.status, 'countdown');
  mgr.stopTickLoop();
});

console.log(`\nALL ${passedCount} SECURITY & SERVER VERIFICATION TESTS PASSED!`);
