/**
 * REALITY RUSH — Authoritative Room, Matchmaking, Tick Sync & Signed Reconnection Manager
 */
import crypto from 'node:crypto';
import { createAntiCheatTracker, validateFinalMatchResult, validatePlayerStateUpdate } from './antiCheat.js';
import { signToken, verifyToken } from './auth.js';
import { persistMatchResult } from './supabaseClient.js';

const BIOMES = [
  'neon_city',
  'void_kingdom',
  'solar_empire',
  'frozen_reality',
  'ancient_temple',
  'cyber_universe',
  'oceanic_abyss',
  'celestial_realm',
];

const REALITY_SHIFTS = [
  'gravity_flip',
  'dissolving_platforms',
  'time_warp_slow',
  'time_warp_fast',
  'world_rotation',
];

const VALID_MODES = new Set(['online_survival', 'online_coop']);
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const RECONNECT_TOKEN_PREFIX = 'rrr1';
const RECONNECT_TOKEN_TTL_MS = 1000 * 60 * 60 * 2;

function generateRoomCode(existing) {
  for (let attempt = 0; attempt < 40; attempt++) {
    let code = 'RR-';
    for (let i = 0; i < 4; i++) {
      code += CODE_ALPHABET[crypto.randomInt(0, CODE_ALPHABET.length)];
    }
    if (!existing.has(code)) return code;
  }
  return `RR-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
}

function hashSeed(seed, mode) {
  return crypto.createHash('sha256').update(`rr:${seed}:${mode}`).digest('hex').slice(0, 16);
}

function computeRpDelta(rankIndex, totalPlayers, ranked) {
  if (!ranked || totalPlayers < 2) return 0;
  if (rankIndex === 0) return 32 + (totalPlayers - 2) * 8;
  if (rankIndex === totalPlayers - 1) return -18;
  return 8;
}

export class RoomManager {
  constructor(opts = {}) {
    this.maxRooms = opts.maxRooms ?? 200;
    this.maxPlayersPerRoom = opts.maxPlayersPerRoom ?? 4;
    this.tickRateHz = opts.tickRateHz ?? 20;
    this.reconnectGraceMs = opts.reconnectGraceMs ?? 20000;
    this.sessionSecret = opts.sessionSecret || crypto.randomBytes(32).toString('hex');

    this.rooms = new Map(); // code -> room
    this.matchmakingQueues = new Map(); // queueKey -> [{ client, joinedAt }]
    this.reconnectTokens = new Map(); // jti -> { roomCode, playerId, expiresAt }
    this.tickInterval = null;
  }

  issueReconnectToken(roomCode, playerId) {
    const jti = crypto.randomBytes(16).toString('hex');
    const exp = Date.now() + RECONNECT_TOKEN_TTL_MS;
    const token = signToken(
      { jti, roomCode, playerId, exp },
      this.sessionSecret,
      RECONNECT_TOKEN_PREFIX,
    );
    this.reconnectTokens.set(jti, { roomCode, playerId, expiresAt: exp });
    return { token, jti };
  }

  revokeReconnectToken(jti) {
    if (jti) this.reconnectTokens.delete(jti);
  }

  startTickLoop() {
    if (this.tickInterval) return;
    const ms = Math.max(25, Math.round(1000 / this.tickRateHz));
    this.tickInterval = setInterval(() => this.tickAllRooms(), ms);
  }

  stopTickLoop() {
    if (this.tickInterval) {
      clearInterval(this.tickInterval);
      this.tickInterval = null;
    }
    for (const room of this.rooms.values()) {
      if (room.countdownTimer) {
        clearInterval(room.countdownTimer);
        room.countdownTimer = null;
      }
    }
  }

  getStats() {
    let activePlayers = 0;
    let activeSpectators = 0;
    let activeMatches = 0;
    for (const room of this.rooms.values()) {
      activePlayers += room.players.size;
      activeSpectators += room.spectators.size;
      if (room.status === 'playing') activeMatches++;
    }
    let queued = 0;
    for (const q of this.matchmakingQueues.values()) queued += q.length;
    return {
      rooms: this.rooms.size,
      activeMatches,
      activePlayers,
      activeSpectators,
      queued,
    };
  }

  createRoom(hostClient, opts = {}) {
    if (!hostClient.authenticated) {
      return { ok: false, error: 'Authentication required.' };
    }
    if (this.rooms.size >= this.maxRooms) {
      return { ok: false, error: 'Server room capacity reached. Try again shortly.' };
    }
    this.leaveCurrentRoom(hostClient);
    this.cancelMatchmaking(hostClient);

    const code = generateRoomCode(this.rooms);
    const mode = VALID_MODES.has(opts.mode) ? opts.mode : 'online_survival';
    const ranked = Boolean(opts.ranked);
    const biome = BIOMES.includes(opts.biome) ? opts.biome : BIOMES[crypto.randomInt(0, BIOMES.length)];

    const room = {
      code,
      mode,
      ranked,
      isPrivate: opts.isPrivate !== false,
      region: hostClient.identity.region || 'NA',
      hostPlayerId: hostClient.identity.playerId,
      status: 'lobby', // 'lobby' | 'countdown' | 'playing' | 'finished'
      seed: crypto.randomInt(100000, 999999999),
      biome,
      createdAt: Date.now(),
      matchStartedAt: 0,
      lastShiftAt: 0,
      nextShiftIndex: 0,
      players: new Map(), // playerId -> playerSlot
      spectators: new Map(), // playerId -> { client, identity }
      rematchVotes: new Set(),
      countdownTimer: null,
    };

    this.rooms.set(code, room);
    const slot = this.attachPlayerToRoom(room, hostClient, false);
    this.broadcastRoomState(room);
    return { ok: true, room, reconnectToken: slot.reconnectToken };
  }

  joinRoom(client, rawCode, { asSpectator = false } = {}) {
    if (!client.authenticated) {
      return { ok: false, error: 'Authentication required.' };
    }
    const code = String(rawCode || '').trim().toUpperCase();
    const room = this.rooms.get(code);
    if (!room) {
      return { ok: false, error: `Room "${code}" not found.` };
    }

    this.leaveCurrentRoom(client);
    this.cancelMatchmaking(client);

    if (asSpectator) {
      room.spectators.set(client.identity.playerId, { client, identity: client.identity });
      client.roomCode = room.code;
      client.isSpectator = true;
      this.broadcastRoomState(room);
      if (room.status === 'playing') {
        this.send(client, {
          type: 'match_start',
          roomCode: room.code,
          mode: room.mode,
          ranked: room.ranked,
          seed: room.seed,
          biome: room.biome,
          spectator: true,
          startedAt: room.matchStartedAt,
          players: this.serializePlayers(room),
        });
      }
      return { ok: true, room, spectator: true };
    }

    if (room.status !== 'lobby') {
      return { ok: false, error: 'Match already in progress. Join as Spectator instead.' };
    }
    if (room.players.size >= this.maxPlayersPerRoom && !room.players.has(client.identity.playerId)) {
      return { ok: false, error: `Room ${code} is full (${this.maxPlayersPerRoom}/${this.maxPlayersPerRoom}).` };
    }

    const slot = this.attachPlayerToRoom(room, client, false);
    this.broadcastRoomState(room);
    return { ok: true, room, reconnectToken: slot.reconnectToken };
  }

  enqueueMatchmaking(client, opts = {}) {
    if (!client.authenticated) return;
    this.leaveCurrentRoom(client);
    this.cancelMatchmaking(client);

    const mode = VALID_MODES.has(opts.mode) ? opts.mode : 'online_survival';
    const ranked = Boolean(opts.ranked);
    const region = client.identity.region || 'NA';
    const queueKey = `${mode}:${ranked ? 'ranked' : 'casual'}:${region}`;

    if (!this.matchmakingQueues.has(queueKey)) {
      this.matchmakingQueues.set(queueKey, []);
    }
    const queue = this.matchmakingQueues.get(queueKey);
    queue.push({ client, joinedAt: Date.now() });
    client.queueKey = queueKey;

    this.send(client, {
      type: 'matchmaking_status',
      queued: true,
      mode,
      ranked,
      region,
      position: queue.length,
    });

    // Pair immediately when 2+ players are queued in the same bucket
    if (queue.length >= 2) {
      const matched = queue.splice(0, Math.min(this.maxPlayersPerRoom, queue.length));
      const host = matched[0].client;
      host.queueKey = null;
      const created = this.createRoom(host, { mode, ranked, isPrivate: false });
      if (created.ok) {
        this.send(host, {
          type: 'room_joined',
          roomCode: created.room.code,
          reconnectToken: created.reconnectToken,
          spectator: false,
        });
        for (let i = 1; i < matched.length; i++) {
          const c = matched[i].client;
          c.queueKey = null;
          const j = this.joinRoom(c, created.room.code, { asSpectator: false });
          if (j.ok) {
            this.send(c, {
              type: 'room_joined',
              roomCode: created.room.code,
              reconnectToken: j.reconnectToken,
              spectator: false,
            });
          }
        }
        for (const p of created.room.players.values()) {
          p.ready = true;
        }
        this.startMatchCountdown(created.room);
      }
    }
  }

  cancelMatchmaking(client) {
    if (!client.queueKey) return;
    const queue = this.matchmakingQueues.get(client.queueKey);
    if (queue) {
      const idx = queue.findIndex((entry) => entry.client === client);
      if (idx >= 0) queue.splice(idx, 1);
      if (queue.length === 0) this.matchmakingQueues.delete(client.queueKey);
    }
    client.queueKey = null;
    this.send(client, { type: 'matchmaking_status', queued: false });
  }

  setReady(client, ready) {
    if (!client.authenticated) return;
    const room = this.rooms.get(client.roomCode);
    if (!room || room.status !== 'lobby') return;
    const slot = room.players.get(client.identity.playerId);
    if (!slot) return;
    slot.ready = Boolean(ready);
    this.broadcastRoomState(room);
  }

  requestStartMatch(client) {
    if (!client.authenticated) return { ok: false, error: 'Authentication required.' };
    const room = this.rooms.get(client.roomCode);
    if (!room || room.status !== 'lobby') return { ok: false, error: 'Room is not in lobby state.' };
    if (room.hostPlayerId !== client.identity.playerId) {
      return { ok: false, error: 'Only the room host can start the match.' };
    }
    if (room.players.size < 2) {
      return { ok: false, error: 'At least 2 runners are required to start an online match.' };
    }
    const allReady = [...room.players.values()].every((p) => p.ready || p.identity.playerId === room.hostPlayerId);
    if (!allReady) {
      return { ok: false, error: 'All players must toggle READY before starting.' };
    }
    this.startMatchCountdown(room);
    return { ok: true };
  }

  startMatchCountdown(room) {
    if (room.status !== 'lobby') return;
    room.status = 'countdown';
    room.seed = crypto.randomInt(100000, 999999999);
    room.biome = BIOMES[crypto.randomInt(0, BIOMES.length)];
    room.rematchVotes.clear();
    this.broadcastRoomState(room);

    let seconds = 3;
    this.broadcast(room, { type: 'countdown', seconds, roomCode: room.code });

    room.countdownTimer = setInterval(() => {
      seconds -= 1;
      if (seconds > 0) {
        this.broadcast(room, { type: 'countdown', seconds, roomCode: room.code });
      } else {
        clearInterval(room.countdownTimer);
        room.countdownTimer = null;
        this.beginMatch(room);
      }
    }, 1000);
  }

  beginMatch(room) {
    room.status = 'playing';
    room.matchStartedAt = Date.now();
    room.lastShiftAt = room.matchStartedAt;
    room.nextShiftIndex = 0;

    for (const slot of room.players.values()) {
      slot.antiCheat = createAntiCheatTracker();
      slot.state = {
        x: 0,
        y: 0,
        lane: 0,
        distance: 0,
        score: 0,
        overdrive: 0,
        overdriveActive: false,
        isJumping: false,
        isSliding: false,
        isDashing: false,
        shieldActive: false,
        gravityInverted: false,
        alive: true,
        orbs: 0,
        shiftsSurvived: 0,
        perfectDodges: 0,
        clientTs: room.matchStartedAt,
      };
      slot.finished = false;
      slot.survivalSec = 0;
    }

    this.broadcast(room, {
      type: 'match_start',
      roomCode: room.code,
      mode: room.mode,
      ranked: room.ranked,
      seed: room.seed,
      biome: room.biome,
      spectator: false,
      startedAt: room.matchStartedAt,
      players: this.serializePlayers(room),
    });
    this.broadcastRoomState(room);
  }

  handlePlayerState(client, rawState) {
    if (!client.authenticated) return;
    const room = this.rooms.get(client.roomCode);
    if (!room || room.status !== 'playing') return;
    const slot = room.players.get(client.identity.playerId);
    if (!slot || slot.finished || slot.client !== client) return;

    const nowMs = Date.now();
    const res = validatePlayerStateUpdate(slot.antiCheat, rawState, nowMs);
    if (res.clampedState) {
      slot.state = res.clampedState;
      slot.survivalSec = (nowMs - room.matchStartedAt) / 1000;
    }

    if (res.disqualified) {
      slot.finished = true;
      slot.state.alive = false;
      this.send(client, {
        type: 'anti_cheat_notice',
        disqualified: true,
        reason: res.reason || 'repeated_physics_violation',
      });
      this.broadcast(room, {
        type: 'match_event',
        event: 'player_disqualified',
        playerId: slot.identity.playerId,
        fullHandle: slot.identity.fullHandle,
      });
      this.checkMatchCompletion(room);
    } else if (!slot.state.alive) {
      slot.finished = true;
      this.broadcast(room, {
        type: 'match_event',
        event: 'player_eliminated',
        playerId: slot.identity.playerId,
        fullHandle: slot.identity.fullHandle,
        score: slot.state.score,
        distance: slot.state.distance,
      });
      this.checkMatchCompletion(room);
    }
  }

  handleMatchEvent(client, msg) {
    if (!client.authenticated) return;
    const room = this.rooms.get(client.roomCode);
    if (!room || room.status !== 'playing') return;
    const slot = room.players.get(client.identity.playerId);
    if (!slot || slot.client !== client) return;

    const allowedEvents = new Set(['overdrive', 'powerup', 'gravity_shift', 'eliminated']);
    if (!allowedEvents.has(msg.event)) return;

    if (msg.event === 'eliminated') {
      slot.state.alive = false;
      slot.finished = true;
      slot.survivalSec = (Date.now() - room.matchStartedAt) / 1000;
    }

    this.broadcast(room, {
      type: 'match_event',
      event: msg.event,
      playerId: slot.identity.playerId,
      fullHandle: slot.identity.fullHandle,
      detail: typeof msg.detail === 'string' ? msg.detail.slice(0, 48) : '',
      serverTs: Date.now(),
    });

    if (msg.event === 'eliminated') {
      this.checkMatchCompletion(room);
    }
  }

  requestRematch(client) {
    if (!client.authenticated) return;
    const room = this.rooms.get(client.roomCode);
    if (!room || room.status !== 'finished') return;
    if (!room.players.has(client.identity.playerId)) return;

    room.rematchVotes.add(client.identity.playerId);
    this.broadcast(room, {
      type: 'rematch_status',
      votes: room.rematchVotes.size,
      needed: room.players.size,
    });

    if (room.rematchVotes.size >= Math.max(2, room.players.size)) {
      room.status = 'lobby';
      for (const slot of room.players.values()) slot.ready = true;
      this.startMatchCountdown(room);
    }
  }

  handleDisconnect(client) {
    this.cancelMatchmaking(client);
    const room = this.rooms.get(client.roomCode);
    if (!room) return;

    if (client.isSpectator) {
      room.spectators.delete(client.identity.playerId);
      this.broadcastRoomState(room);
      return;
    }

    const slot = room.players.get(client.identity.playerId);
    if (!slot || slot.client !== client) return;

    if (room.status === 'playing' && !slot.finished) {
      // Hold slot during reconnect grace window
      slot.connected = false;
      slot.client = null;
      slot.disconnectedAt = Date.now();
      this.broadcast(room, {
        type: 'match_event',
        event: 'player_disconnected',
        playerId: slot.identity.playerId,
        fullHandle: slot.identity.fullHandle,
        graceMs: this.reconnectGraceMs,
      });
      this.broadcastRoomState(room);
    } else {
      this.removePlayerFromRoom(room, client.identity.playerId);
    }
  }

  /**
   * Cryptographically verifies signed reconnect token, checks identity binding and
   * active-session hijacking prevention, then rotates the token (single-use).
   */
  handleReconnect(client, token) {
    const verified = verifyToken(token, this.sessionSecret, RECONNECT_TOKEN_PREFIX);
    if (!verified.ok) {
      return { ok: false, error: 'Reconnect token signature invalid or expired.' };
    }

    const { jti, roomCode, playerId } = verified.payload;
    const record = this.reconnectTokens.get(jti);
    if (!record || record.expiresAt < Date.now() || record.roomCode !== roomCode || record.playerId !== playerId) {
      return { ok: false, error: 'Reconnect token revoked or already used.' };
    }

    // If socket already authenticated as a DIFFERENT player, reject impersonation attempt
    if (client.authenticated && client.identity.playerId !== playerId) {
      return { ok: false, error: 'Reconnect token does not belong to authenticated player.' };
    }

    const room = this.rooms.get(roomCode);
    if (!room) {
      this.reconnectTokens.delete(jti);
      return { ok: false, error: 'Room no longer exists.' };
    }
    const slot = room.players.get(playerId);
    if (!slot || slot.reconnectTokenJti !== jti) {
      return { ok: false, error: 'Player slot no longer available.' };
    }
    if (slot.connected && slot.client && slot.client !== client) {
      return { ok: false, error: 'Player slot is currently active on another connection.' };
    }

    // Rotate reconnect token (single-use)
    this.revokeReconnectToken(jti);
    const nextTok = this.issueReconnectToken(room.code, playerId);
    slot.reconnectToken = nextTok.token;
    slot.reconnectTokenJti = nextTok.jti;

    slot.client = client;
    slot.connected = true;
    slot.disconnectedAt = 0;
    client.identity = { ...slot.identity };
    client.authenticated = true;
    client.roomCode = room.code;
    client.isSpectator = false;

    this.send(client, {
      type: 'room_reconnected',
      roomCode: room.code,
      reconnectToken: nextTok.token,
    });

    this.broadcast(room, {
      type: 'match_event',
      event: 'player_reconnected',
      playerId: slot.identity.playerId,
      fullHandle: slot.identity.fullHandle,
    });
    this.broadcastRoomState(room);

    if (room.status === 'playing') {
      this.send(client, {
        type: 'match_start',
        roomCode: room.code,
        mode: room.mode,
        ranked: room.ranked,
        seed: room.seed,
        biome: room.biome,
        spectator: false,
        reconnected: true,
        startedAt: room.matchStartedAt,
        players: this.serializePlayers(room),
      });
    }
    return { ok: true, room, reconnectToken: nextTok.token };
  }

  leaveCurrentRoom(client) {
    const room = this.rooms.get(client.roomCode);
    if (!room) return;
    if (client.isSpectator) {
      room.spectators.delete(client.identity.playerId);
    } else {
      this.removePlayerFromRoom(room, client.identity.playerId);
    }
    client.roomCode = null;
    client.isSpectator = false;
  }

  removePlayerFromRoom(room, playerId) {
    const slot = room.players.get(playerId);
    if (slot?.reconnectTokenJti) {
      this.revokeReconnectToken(slot.reconnectTokenJti);
    }
    room.players.delete(playerId);
    room.rematchVotes.delete(playerId);

    if (room.players.size === 0) {
      if (room.countdownTimer) clearInterval(room.countdownTimer);
      this.rooms.delete(room.code);
      return;
    }

    if (room.hostPlayerId === playerId) {
      room.hostPlayerId = room.players.keys().next().value;
    }
    this.broadcastRoomState(room);
    if (room.status === 'playing') {
      this.checkMatchCompletion(room);
    }
  }

  tickAllRooms() {
    const nowMs = Date.now();
    for (const room of this.rooms.values()) {
      if (room.status !== 'playing') continue;

      let stateChanged = false;
      for (const slot of room.players.values()) {
        if (!slot.connected && !slot.finished && nowMs - slot.disconnectedAt > this.reconnectGraceMs) {
          slot.finished = true;
          slot.state.alive = false;
          stateChanged = true;
        }
      }

      if (nowMs - room.lastShiftAt >= 18000) {
        room.lastShiftAt = nowMs;
        const shiftType = REALITY_SHIFTS[(room.seed + room.nextShiftIndex) % REALITY_SHIFTS.length];
        room.nextShiftIndex += 1;
        this.broadcast(room, {
          type: 'sync_shift',
          shiftType,
          serverTs: nowMs,
          sequence: room.nextShiftIndex,
        });
      }

      const players = [];
      for (const slot of room.players.values()) {
        players.push({
          playerId: slot.identity.playerId,
          fullHandle: slot.identity.fullHandle,
          skin: slot.identity.skin,
          connected: slot.connected,
          ...slot.state,
        });
      }

      this.broadcast(room, {
        type: 'state_snapshot',
        serverTs: nowMs,
        elapsedSec: Math.round(((nowMs - room.matchStartedAt) / 1000) * 100) / 100,
        players,
      });

      if (room.mode === 'online_coop' && nowMs - room.matchStartedAt >= 90000) {
        this.finishMatch(room);
      } else if (stateChanged) {
        this.checkMatchCompletion(room);
      }
    }
  }

  checkMatchCompletion(room) {
    if (room.status !== 'playing') return;
    const slots = [...room.players.values()];
    const aliveSlots = slots.filter((s) => !s.finished && s.state.alive);

    if (room.mode === 'online_survival') {
      if (aliveSlots.length === 0 || (slots.length >= 2 && aliveSlots.length <= 1)) {
        this.finishMatch(room);
      }
    } else if (room.mode === 'online_coop') {
      if (aliveSlots.length === 0) {
        this.finishMatch(room);
      }
    }
  }

  finishMatch(room) {
    if (room.status === 'finished') return;
    room.status = 'finished';
    const durationSec = Math.round(((Date.now() - room.matchStartedAt) / 1000) * 10) / 10;

    const standings = [...room.players.values()]
      .map((slot) => {
        const check = validateFinalMatchResult({
          score: slot.state.score,
          distance: slot.state.distance,
          survivalSec: slot.survivalSec || durationSec,
          perfectDodges: slot.state.perfectDodges,
          shiftsSurvived: slot.state.shiftsSurvived,
        });
        return {
          playerId: slot.identity.playerId,
          fullHandle: slot.identity.fullHandle,
          region: slot.identity.region,
          skin: slot.identity.skin,
          division: slot.identity.division || 'rookie',
          score: slot.state.score,
          distance: Math.round(slot.state.distance),
          survivalSec: Math.round((slot.survivalSec || durationSec) * 10) / 10,
          perfectDodges: slot.state.perfectDodges,
          shiftsSurvived: slot.state.shiftsSurvived,
          alive: slot.state.alive,
          disqualified: slot.antiCheat.disqualified,
          verified: check.verified && !slot.antiCheat.disqualified,
          rpDelta: 0,
        };
      })
      .sort((a, b) => {
        if (a.disqualified !== b.disqualified) return a.disqualified ? 1 : -1;
        if (a.alive !== b.alive) return a.alive ? -1 : 1;
        return b.score - a.score;
      });

    standings.forEach((entry, idx) => {
      entry.rank = idx + 1;
      entry.rpDelta = entry.disqualified ? -25 : computeRpDelta(idx, standings.length, room.ranked);
    });

    const winner = standings[0] || null;
    const summary = {
      roomCode: room.code,
      mode: room.mode,
      ranked: room.ranked,
      region: room.region,
      seed: room.seed,
      seedHash: hashSeed(room.seed, room.mode),
      biome: room.biome,
      durationSec,
      winnerPlayerId: winner?.playerId || null,
      winnerHandle: winner?.fullHandle || '—',
      standings,
    };

    this.broadcast(room, { type: 'match_result', ...summary });
    this.broadcastRoomState(room);
    void persistMatchResult(summary);
  }

  attachPlayerToRoom(room, client, ready) {
    const existing = room.players.get(client.identity.playerId);
    if (existing?.reconnectTokenJti) {
      this.revokeReconnectToken(existing.reconnectTokenJti);
    }
    const { token: reconnectToken, jti: reconnectTokenJti } = this.issueReconnectToken(room.code, client.identity.playerId);
    const slot = {
      identity: { ...client.identity },
      client,
      connected: true,
      disconnectedAt: 0,
      ready,
      finished: false,
      survivalSec: 0,
      reconnectToken,
      reconnectTokenJti,
      antiCheat: createAntiCheatTracker(),
      state: {
        x: 0,
        y: 0,
        lane: 0,
        distance: 0,
        score: 0,
        overdrive: 0,
        overdriveActive: false,
        isJumping: false,
        isSliding: false,
        isDashing: false,
        shieldActive: false,
        gravityInverted: false,
        alive: true,
        orbs: 0,
        shiftsSurvived: 0,
        perfectDodges: 0,
        clientTs: Date.now(),
      },
    };
    room.players.set(client.identity.playerId, slot);
    client.roomCode = room.code;
    client.isSpectator = false;
    return slot;
  }

  serializePlayers(room) {
    return [...room.players.values()].map((s) => ({
      playerId: s.identity.playerId,
      fullHandle: s.identity.fullHandle,
      region: s.identity.region,
      skin: s.identity.skin,
      division: s.identity.division || 'rookie',
      ready: s.ready,
      connected: s.connected,
      isHost: s.identity.playerId === room.hostPlayerId,
    }));
  }

  broadcastRoomState(room) {
    this.broadcast(room, {
      type: 'room_state',
      roomCode: room.code,
      mode: room.mode,
      ranked: room.ranked,
      isPrivate: room.isPrivate,
      status: room.status,
      hostPlayerId: room.hostPlayerId,
      biome: room.biome,
      maxPlayers: this.maxPlayersPerRoom,
      spectatorCount: room.spectators.size,
      players: this.serializePlayers(room),
    });
  }

  broadcast(room, payload) {
    const raw = JSON.stringify(payload);
    for (const slot of room.players.values()) {
      if (slot.client && slot.connected) {
        this.sendRaw(slot.client, raw);
      }
    }
    for (const spec of room.spectators.values()) {
      this.sendRaw(spec.client, raw);
    }
  }

  send(client, payload) {
    this.sendRaw(client, JSON.stringify(payload));
  }

  sendRaw(client, raw) {
    if (client.ws && client.ws.readyState === 1) {
      client.ws.send(raw);
    }
  }
}
