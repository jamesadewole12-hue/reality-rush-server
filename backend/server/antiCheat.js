/**
 * REALITY RUSH — Server-Side Authoritative Validation & Anti-Cheat Module
 * Validates incoming runner telemetry, movement bounds, score rates, and power-up timing.
 */

export const ANTI_CHEAT_BOUNDS = {
  MAX_SPEED_MPS: 88, // Includes Overdrive + Time Warp Fast + Impossible multiplier
  MAX_ABS_X: 5.2,
  MIN_Y: -2.5,
  MAX_Y: 14.5,
  MAX_SCORE_PER_SEC: 4200,
  MAX_OVERDRIVE_DURATION_MS: 14000,
  MAX_SHIELD_COOLDOWN_GAP_MS: 1500,
  MAX_STRIKES: 6,
};

export function createAntiCheatTracker() {
  return {
    lastTickMs: 0,
    lastDistance: 0,
    lastScore: 0,
    overdriveStartedMs: 0,
    strikes: 0,
    flags: [],
    disqualified: false,
  };
}

/**
 * Validates and clamps a player's incoming state update against authoritative physics bounds.
 * Returns { valid, clampedState, strikeAdded, disqualified, reason }.
 */
export function validatePlayerStateUpdate(tracker, rawState, nowMs) {
  if (tracker.disqualified) {
    return { valid: false, clampedState: null, strikeAdded: false, disqualified: true, reason: 'disqualified' };
  }

  const dtSec = tracker.lastTickMs > 0 ? Math.max(0.016, Math.min(2.0, (nowMs - tracker.lastTickMs) / 1000)) : 0.05;
  const x = Number.isFinite(rawState.x) ? rawState.x : 0;
  const y = Number.isFinite(rawState.y) ? rawState.y : 0;
  const lane = Number.isFinite(rawState.lane) ? Math.max(-1, Math.min(1, Math.round(rawState.lane))) : 0;
  const distance = Number.isFinite(rawState.distance) ? Math.max(0, rawState.distance) : tracker.lastDistance;
  const score = Number.isFinite(rawState.score) ? Math.max(0, Math.floor(rawState.score)) : tracker.lastScore;
  const overdrive = Number.isFinite(rawState.overdrive) ? Math.max(0, Math.min(100, rawState.overdrive)) : 0;
  const overdriveActive = Boolean(rawState.overdriveActive);

  let strikeReason = null;

  // 1. Spatial bounds check
  if (Math.abs(x) > ANTI_CHEAT_BOUNDS.MAX_ABS_X || y < ANTI_CHEAT_BOUNDS.MIN_Y || y > ANTI_CHEAT_BOUNDS.MAX_Y) {
    strikeReason = 'out_of_bounds_position';
  }

  // 2. Distance monotonicity & speed ceiling check
  const distDelta = distance - tracker.lastDistance;
  const maxDistDelta = dtSec * ANTI_CHEAT_BOUNDS.MAX_SPEED_MPS * 1.4 + 12;
  if (tracker.lastTickMs > 0 && (distDelta < -8 || distDelta > maxDistDelta)) {
    strikeReason = 'impossible_distance_delta';
  }

  // 3. Score growth rate check
  const scoreDelta = score - tracker.lastScore;
  const maxScoreDelta = dtSec * ANTI_CHEAT_BOUNDS.MAX_SCORE_PER_SEC + 1800;
  if (tracker.lastTickMs > 0 && (scoreDelta < -50 || scoreDelta > maxScoreDelta)) {
    strikeReason = 'impossible_score_delta';
  }

  // 4. Overdrive duration check
  if (overdriveActive) {
    if (tracker.overdriveStartedMs === 0) {
      tracker.overdriveStartedMs = nowMs;
    } else if (nowMs - tracker.overdriveStartedMs > ANTI_CHEAT_BOUNDS.MAX_OVERDRIVE_DURATION_MS) {
      strikeReason = 'overdrive_duration_exceeded';
    }
  } else {
    tracker.overdriveStartedMs = 0;
  }

  let strikeAdded = false;
  if (strikeReason) {
    tracker.strikes += 1;
    strikeAdded = true;
    if (tracker.flags.length < 12) {
      tracker.flags.push(`${strikeReason}@${Math.round(nowMs)}`);
    }
    if (tracker.strikes >= ANTI_CHEAT_BOUNDS.MAX_STRIKES) {
      tracker.disqualified = true;
    }
  }

  // Clamp authoritative snapshot
  const safeDistance =
    tracker.lastTickMs > 0
      ? Math.max(tracker.lastDistance, Math.min(tracker.lastDistance + maxDistDelta, distance))
      : distance;
  const safeScore =
    tracker.lastTickMs > 0
      ? Math.max(tracker.lastScore, Math.min(tracker.lastScore + Math.floor(maxScoreDelta), score))
      : score;

  tracker.lastTickMs = nowMs;
  tracker.lastDistance = safeDistance;
  tracker.lastScore = safeScore;

  return {
    valid: !strikeAdded,
    strikeAdded,
    disqualified: tracker.disqualified,
    reason: strikeReason,
    clampedState: {
      x: Math.max(-ANTI_CHEAT_BOUNDS.MAX_ABS_X, Math.min(ANTI_CHEAT_BOUNDS.MAX_ABS_X, x)),
      y: Math.max(ANTI_CHEAT_BOUNDS.MIN_Y, Math.min(ANTI_CHEAT_BOUNDS.MAX_Y, y)),
      lane,
      distance: Math.round(safeDistance * 10) / 10,
      score: Math.floor(safeScore),
      overdrive: Math.round(overdrive),
      overdriveActive: overdriveActive && !tracker.disqualified,
      isJumping: Boolean(rawState.isJumping),
      isSliding: Boolean(rawState.isSliding),
      isDashing: Boolean(rawState.isDashing),
      shieldActive: Boolean(rawState.shieldActive),
      gravityInverted: Boolean(rawState.gravityInverted),
      alive: rawState.alive !== false && !tracker.disqualified,
      orbs: Number.isFinite(rawState.orbs) ? Math.max(0, Math.floor(rawState.orbs)) : 0,
      shiftsSurvived: Number.isFinite(rawState.shiftsSurvived) ? Math.max(0, Math.floor(rawState.shiftsSurvived)) : 0,
      perfectDodges: Number.isFinite(rawState.perfectDodges) ? Math.max(0, Math.floor(rawState.perfectDodges)) : 0,
      clientTs: Number.isFinite(rawState.clientTs) ? rawState.clientTs : nowMs,
    },
  };
}

/**
 * Final end-of-match Fair Play check before persisting to Supabase leaderboards.
 */
export function validateFinalMatchResult({ score, distance, survivalSec, perfectDodges, shiftsSurvived }) {
  const flags = [];
  if (distance > 0 && survivalSec < distance / 90) {
    flags.push('speed_ceiling_exceeded');
  }
  const maxAllowedScore = distance * 75 + perfectDodges * 350 + shiftsSurvived * 800 + 6000;
  if (score > maxAllowedScore) {
    flags.push('score_ratio_exceeded');
  }
  if (score < 0 || distance < 0 || survivalSec < 0) {
    flags.push('negative_metric');
  }
  return {
    verified: flags.length === 0,
    flags,
  };
}
