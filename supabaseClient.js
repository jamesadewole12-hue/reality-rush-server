/**
 * REALITY RUSH — Optional Supabase Service-Role Persistence & Identity Adapter
 * Uses SUPABASE_SERVICE_ROLE_KEY strictly on the server to:
 *   1. Verify WebSocket player identities against player_profiles.secret_token_hash.
 *   2. Persist authoritative match_history and verified = true leaderboard scores.
 *   3. Apply server-validated Ranked RP, shard rewards, and progression updates.
 */

let supabase = null;

export async function initSupabasePersistence() {
  const url = (process.env.SUPABASE_URL || '').trim();
  const serviceKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();

  if (!url || !serviceKey) {
    console.log('[Supabase] SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY not set — running in memory-only mode.');
    return false;
  }

  try {
    const { createClient } = await import('@supabase/supabase-js');
    supabase = createClient(url, serviceKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    console.log(`[Supabase] Service-role persistence enabled for ${url}`);
    return true;
  } catch (err) {
    console.warn('[Supabase] Failed to initialize client:', err?.message || err);
    supabase = null;
    return false;
  }
}

export function isSupabaseEnabled() {
  return supabase !== null;
}

/**
 * Fetches authoritative player profile + progression + secret_token_hash from Supabase
 * using service_role so the WebSocket server never trusts client-supplied identity or RP.
 */
export async function fetchAuthoritativePlayerIdentity(playerId) {
  if (!supabase || !isUuid(playerId)) return null;

  try {
    const { data: profile, error: profErr } = await supabase
      .from('player_profiles')
      .select('player_id, nickname, discriminator, full_handle, region, secret_token_hash')
      .eq('player_id', playerId)
      .maybeSingle();

    if (profErr || !profile) return null;

    const { data: prog } = await supabase
      .from('player_progression')
      .select('ranked_rp, division, equipped_skin')
      .eq('player_id', playerId)
      .maybeSingle();

    return {
      playerId: profile.player_id,
      nickname: profile.nickname,
      discriminator: profile.discriminator,
      fullHandle: profile.full_handle,
      region: profile.region || 'NA',
      secretTokenHash: profile.secret_token_hash,
      skin: prog?.equipped_skin || 'vanguard',
      division: prog?.division || 'rookie',
      rankedRp: Number.isFinite(prog?.ranked_rp) ? prog.ranked_rp : 100,
    };
  } catch (err) {
    console.warn('[Supabase] fetchAuthoritativePlayerIdentity exception:', err?.message || err);
    return null;
  }
}

export async function persistMatchResult(matchSummary) {
  if (!supabase) return { persisted: false, reason: 'disabled' };

  try {
    const { error: matchErr } = await supabase.from('match_history').insert({
      room_code: matchSummary.roomCode,
      mode: matchSummary.mode,
      ranked: Boolean(matchSummary.ranked),
      region: matchSummary.region || 'NA',
      seed: matchSummary.seed,
      biome: matchSummary.biome,
      winner_player_id: isUuid(matchSummary.winnerPlayerId) ? matchSummary.winnerPlayerId : null,
      participants_json: matchSummary.standings,
      duration_sec: matchSummary.durationSec,
    });

    if (matchErr) {
      console.warn('[Supabase] match_history insert error:', matchErr.message);
    }

    // Persist verified individual scores via trusted service_role RPC
    for (const p of matchSummary.standings) {
      if (p.verified && !p.disqualified && p.score > 0) {
        const { error: lbErr } = await supabase.rpc('server_record_verified_score', {
          p_player_id: isUuid(p.playerId) ? p.playerId : null,
          p_handle: p.fullHandle,
          p_region: p.region || 'NA',
          p_mode: matchSummary.mode,
          p_score: Math.floor(p.score),
          p_distance: Math.floor(p.distance),
          p_survival_sec: Math.round(p.survivalSec * 10) / 10,
          p_perfect_dodges: p.perfectDodges || 0,
          p_shifts_completed: p.shiftsSurvived || 0,
          p_division: p.division || 'rookie',
          p_skin: p.skin || 'vanguard',
          p_seed: matchSummary.seed,
          p_seed_hash: matchSummary.seedHash,
        });
        if (lbErr) {
          console.warn('[Supabase] server_record_verified_score error:', lbErr.message);
        }
      }

      // Apply authoritative progression, RP delta, and shards via service_role RPC
      if (isUuid(p.playerId)) {
        const won = p.rank === 1 && !p.disqualified;
        const shardsEarned = p.disqualified ? 0 : Math.min(250, Math.max(10, Math.floor(p.score / 250) + (won ? 40 : 15)));
        const { error: progErr } = await supabase.rpc('server_apply_match_progression', {
          p_player_id: p.playerId,
          p_rp_delta: p.rpDelta || 0,
          p_shards_delta: shardsEarned,
          p_score: p.disqualified ? 0 : Math.floor(p.score),
          p_distance: p.disqualified ? 0 : Math.floor(p.distance),
          p_survival_sec: p.disqualified ? 0 : Math.round(p.survivalSec * 10) / 10,
          p_perfect_dodges: p.disqualified ? 0 : p.perfectDodges || 0,
          p_shifts_survived: p.disqualified ? 0 : p.shiftsSurvived || 0,
          p_mode: matchSummary.mode,
          p_won: won,
        });
        if (progErr) {
          console.warn('[Supabase] server_apply_match_progression error:', progErr.message);
        }
      }
    }

    return { persisted: true };
  } catch (err) {
    console.warn('[Supabase] persistMatchResult exception:', err?.message || err);
    return { persisted: false, reason: 'error' };
  }
}

function isUuid(str) {
  return typeof str === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(str);
}
