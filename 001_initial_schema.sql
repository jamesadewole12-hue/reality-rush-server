-- ============================================================================
-- REALITY RUSH — Supabase PostgreSQL Schema Migration 001 (Security Hardened)
-- Anonymous Arcade Identity, Progression, Leaderboards, Ghosts, Community
-- Levels, Tournaments, Match History, Cosmetic Catalog, and Fair Play.
-- Zero PII collected (no email, password, phone, or real names).
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. PLAYER PROFILES (Anonymous Arcade Identity with Unique Discriminator)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.player_profiles (
  player_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id UUID UNIQUE,
  nickname TEXT NOT NULL CHECK (char_length(trim(nickname)) BETWEEN 2 AND 16),
  discriminator TEXT NOT NULL CHECK (discriminator ~ '^[0-9]{4}$'),
  full_handle TEXT GENERATED ALWAYS AS (nickname || '#' || discriminator) STORED,
  region TEXT NOT NULL DEFAULT 'NA' CHECK (region IN ('NA', 'EU', 'ASIA', 'LATAM', 'OCE')),
  secret_token_hash TEXT NOT NULL CHECK (char_length(secret_token_hash) = 64),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Prevent duplicate (nickname, discriminator) collisions case-insensitively
CREATE UNIQUE INDEX IF NOT EXISTS idx_player_profiles_handle_unique
  ON public.player_profiles (lower(nickname), discriminator);

CREATE INDEX IF NOT EXISTS idx_player_profiles_region
  ON public.player_profiles (region);

-- ----------------------------------------------------------------------------
-- 2. PLAYER PROGRESSION (Server-Validated Cosmetics, Ranked RP, Stats, Settings)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.player_progression (
  player_id UUID PRIMARY KEY REFERENCES public.player_profiles(player_id) ON DELETE CASCADE,
  shards INTEGER NOT NULL DEFAULT 100 CHECK (shards >= 0 AND shards <= 10000000),
  best_score INTEGER NOT NULL DEFAULT 0 CHECK (best_score >= 0),
  best_distance INTEGER NOT NULL DEFAULT 0 CHECK (best_distance >= 0),
  best_survival_sec REAL NOT NULL DEFAULT 0 CHECK (best_survival_sec >= 0),
  best_perfect_dodges_run INTEGER NOT NULL DEFAULT 0 CHECK (best_perfect_dodges_run >= 0),
  best_shifts_run INTEGER NOT NULL DEFAULT 0 CHECK (best_shifts_run >= 0),
  total_runs INTEGER NOT NULL DEFAULT 0 CHECK (total_runs >= 0),
  total_perfect_dodges INTEGER NOT NULL DEFAULT 0 CHECK (total_perfect_dodges >= 0),
  total_shifts_survived INTEGER NOT NULL DEFAULT 0 CHECK (total_shifts_survived >= 0),
  impossible_best_score INTEGER NOT NULL DEFAULT 0 CHECK (impossible_best_score >= 0),
  impossible_best_distance INTEGER NOT NULL DEFAULT 0 CHECK (impossible_best_distance >= 0),
  ranked_rp INTEGER NOT NULL DEFAULT 100 CHECK (ranked_rp >= 0 AND ranked_rp <= 100000),
  peak_rp INTEGER NOT NULL DEFAULT 100 CHECK (peak_rp >= 0 AND peak_rp <= 100000),
  division TEXT NOT NULL DEFAULT 'rookie'
    CHECK (division IN ('rookie', 'challenger', 'vanguard', 'architect', 'reality_legend')),
  versus_matches INTEGER NOT NULL DEFAULT 0 CHECK (versus_matches >= 0),
  versus_wins INTEGER NOT NULL DEFAULT 0 CHECK (versus_wins >= 0),
  coop_matches INTEGER NOT NULL DEFAULT 0 CHECK (coop_matches >= 0),
  coop_wins INTEGER NOT NULL DEFAULT 0 CHECK (coop_wins >= 0),
  tournaments_won INTEGER NOT NULL DEFAULT 0 CHECK (tournaments_won >= 0),
  unlocked_skins JSONB NOT NULL DEFAULT '["vanguard"]'::jsonb,
  equipped_skin TEXT NOT NULL DEFAULT 'vanguard',
  unlocked_trails JSONB NOT NULL DEFAULT '["trail_default"]'::jsonb,
  equipped_trail TEXT NOT NULL DEFAULT 'trail_default',
  unlocked_victory_anims JSONB NOT NULL DEFAULT '["vic_salute"]'::jsonb,
  equipped_victory_anim TEXT NOT NULL DEFAULT 'vic_salute',
  unlocked_overdrive_forms JSONB NOT NULL DEFAULT '["od_aegis"]'::jsonb,
  equipped_overdrive_form TEXT NOT NULL DEFAULT 'od_aegis',
  unlocked_achievements JSONB NOT NULL DEFAULT '[]'::jsonb,
  settings_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ----------------------------------------------------------------------------
-- 2B. COSMETIC CATALOG (Authoritative Server-Side Pricing for Purchases)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.cosmetic_catalog (
  category TEXT NOT NULL CHECK (category IN ('skin', 'trail', 'victory_anim', 'overdrive_form')),
  item_id TEXT NOT NULL CHECK (char_length(trim(item_id)) BETWEEN 2 AND 48),
  shard_cost INTEGER NOT NULL CHECK (shard_cost >= 0 AND shard_cost <= 1000000),
  purchasable BOOLEAN NOT NULL DEFAULT true,
  PRIMARY KEY (category, item_id)
);

-- ----------------------------------------------------------------------------
-- 3. LEADERBOARD ENTRIES (Verified Flag Defaults to FALSE — Server-Only TRUE)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.leaderboard_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  player_id UUID REFERENCES public.player_profiles(player_id) ON DELETE SET NULL,
  handle TEXT NOT NULL CHECK (char_length(trim(handle)) BETWEEN 2 AND 24),
  region TEXT NOT NULL DEFAULT 'NA' CHECK (region IN ('NA', 'EU', 'ASIA', 'LATAM', 'OCE')),
  mode TEXT NOT NULL CHECK (mode IN (
    'endless', 'stage', 'daily', 'code', 'versus', 'coop',
    'impossible', 'custom', 'ranked', 'tournament',
    'online_survival', 'online_coop'
  )),
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 5000000),
  distance INTEGER NOT NULL CHECK (distance >= 0 AND distance <= 250000),
  survival_sec REAL NOT NULL CHECK (survival_sec >= 0 AND survival_sec <= 7200),
  perfect_dodges INTEGER NOT NULL DEFAULT 0 CHECK (perfect_dodges >= 0 AND perfect_dodges <= 5000),
  shifts_completed INTEGER NOT NULL DEFAULT 0 CHECK (shifts_completed >= 0 AND shifts_completed <= 500),
  division TEXT NOT NULL DEFAULT 'rookie'
    CHECK (division IN ('rookie', 'challenger', 'vanguard', 'architect', 'reality_legend')),
  skin TEXT NOT NULL DEFAULT 'Vanguard Mk-I',
  seed INTEGER NOT NULL,
  seed_hash TEXT NOT NULL CHECK (char_length(seed_hash) BETWEEN 4 AND 64),
  verified BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Anti-cheat physics & score-ratio sanity constraints
  CONSTRAINT chk_lb_speed_sanity CHECK (
    distance = 0 OR survival_sec >= (distance::real / 90.0)
  ),
  CONSTRAINT chk_lb_score_sanity CHECK (
    score <= (distance * 75) + (perfect_dodges * 350) + (shifts_completed * 800) + 6000
  )
);

CREATE INDEX IF NOT EXISTS idx_leaderboard_global_score
  ON public.leaderboard_entries (mode, verified, score DESC)
  WHERE verified = true;

CREATE INDEX IF NOT EXISTS idx_leaderboard_region_score
  ON public.leaderboard_entries (region, mode, score DESC)
  WHERE verified = true;

CREATE INDEX IF NOT EXISTS idx_leaderboard_player
  ON public.leaderboard_entries (player_id, created_at DESC);

-- ----------------------------------------------------------------------------
-- 4. GHOST RECORDINGS (Deterministic Seed + Compressed Frame Samples)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ghost_recordings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code TEXT UNIQUE NOT NULL CHECK (char_length(code) BETWEEN 6 AND 2048),
  player_id UUID REFERENCES public.player_profiles(player_id) ON DELETE SET NULL,
  runner_name TEXT NOT NULL CHECK (char_length(trim(runner_name)) BETWEEN 2 AND 24),
  seed INTEGER NOT NULL,
  biome TEXT NOT NULL,
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 5000000),
  distance INTEGER NOT NULL CHECK (distance >= 0 AND distance <= 250000),
  time_sec REAL NOT NULL CHECK (time_sec >= 0 AND time_sec <= 7200),
  samples_json JSONB NOT NULL CHECK (jsonb_typeof(samples_json) = 'array' AND jsonb_array_length(samples_json) <= 400),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ghost_recordings_seed_score
  ON public.ghost_recordings (seed, score DESC);

CREATE INDEX IF NOT EXISTS idx_ghost_recordings_biome_score
  ON public.ghost_recordings (biome, score DESC);

-- ----------------------------------------------------------------------------
-- 5. COMMUNITY LEVELS (Moderation Defaults to 'pending' — Server Approval Only)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.community_levels (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code TEXT UNIQUE NOT NULL CHECK (char_length(code) BETWEEN 6 AND 4096),
  creator_id UUID REFERENCES public.player_profiles(player_id) ON DELETE SET NULL,
  title TEXT NOT NULL CHECK (char_length(trim(title)) BETWEEN 2 AND 48),
  author_handle TEXT NOT NULL CHECK (char_length(trim(author_handle)) BETWEEN 2 AND 24),
  biome TEXT NOT NULL,
  difficulty TEXT NOT NULL DEFAULT 'Normal'
    CHECK (difficulty IN ('Normal', 'Hard', 'Expert', 'Impossible')),
  data_json JSONB NOT NULL,
  rating_sum INTEGER NOT NULL DEFAULT 0 CHECK (rating_sum >= 0),
  rating_count INTEGER NOT NULL DEFAULT 0 CHECK (rating_count >= 0),
  rating_avg REAL GENERATED ALWAYS AS (
    CASE WHEN rating_count > 0 THEN rating_sum::real / rating_count ELSE 0 END
  ) STORED,
  favorites_count INTEGER NOT NULL DEFAULT 0 CHECK (favorites_count >= 0),
  play_count INTEGER NOT NULL DEFAULT 0 CHECK (play_count >= 0),
  validated BOOLEAN NOT NULL DEFAULT false,
  report_count INTEGER NOT NULL DEFAULT 0 CHECK (report_count >= 0),
  moderation_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (moderation_status IN ('pending', 'approved', 'flagged', 'hidden', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_community_levels_catalog
  ON public.community_levels (moderation_status, favorites_count DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_community_levels_creator
  ON public.community_levels (creator_id, created_at DESC);

-- Deduplicated per-player level ratings & reports (prevents vote/flag stuffing)
CREATE TABLE IF NOT EXISTS public.community_level_ratings (
  level_id UUID NOT NULL REFERENCES public.community_levels(id) ON DELETE CASCADE,
  player_id UUID NOT NULL REFERENCES public.player_profiles(player_id) ON DELETE CASCADE,
  stars INTEGER NOT NULL CHECK (stars BETWEEN 1 AND 5),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (level_id, player_id)
);

CREATE TABLE IF NOT EXISTS public.community_level_reports (
  level_id UUID NOT NULL REFERENCES public.community_levels(id) ON DELETE CASCADE,
  player_id UUID NOT NULL REFERENCES public.player_profiles(player_id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK (char_length(trim(reason)) BETWEEN 2 AND 120),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (level_id, player_id)
);

-- ----------------------------------------------------------------------------
-- 6. TOURNAMENTS & TOURNAMENT ENTRIES (Verified Flag Defaults to FALSE)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.tournaments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  subtitle TEXT NOT NULL DEFAULT '',
  biome TEXT NOT NULL DEFAULT 'neon_city',
  seed INTEGER NOT NULL,
  mode TEXT NOT NULL DEFAULT 'tournament',
  is_impossible BOOLEAN NOT NULL DEFAULT false,
  reward_shards INTEGER NOT NULL DEFAULT 500 CHECK (reward_shards >= 0),
  status TEXT NOT NULL DEFAULT 'scheduled'
    CHECK (status IN ('scheduled', 'active', 'completed')),
  starts_at TIMESTAMPTZ NOT NULL,
  ends_at TIMESTAMPTZ NOT NULL,
  bracket_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tournaments_status_window
  ON public.tournaments (status, starts_at DESC);

CREATE TABLE IF NOT EXISTS public.tournament_entries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tournament_id UUID NOT NULL REFERENCES public.tournaments(id) ON DELETE CASCADE,
  player_id UUID NOT NULL REFERENCES public.player_profiles(player_id) ON DELETE CASCADE,
  handle TEXT NOT NULL,
  round_idx INTEGER NOT NULL DEFAULT 0 CHECK (round_idx BETWEEN 0 AND 7),
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 5000000),
  distance INTEGER NOT NULL CHECK (distance >= 0 AND distance <= 250000),
  survival_sec REAL NOT NULL CHECK (survival_sec >= 0),
  seed_hash TEXT NOT NULL,
  verified BOOLEAN NOT NULL DEFAULT false,
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tournament_id, player_id, round_idx)
);

CREATE INDEX IF NOT EXISTS idx_tournament_entries_ranking
  ON public.tournament_entries (tournament_id, round_idx, score DESC)
  WHERE verified = true;

-- ----------------------------------------------------------------------------
-- 7. ONLINE MATCH HISTORY & FAIR PLAY REPORTS
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.match_history (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  room_code TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('online_survival', 'online_coop')),
  ranked BOOLEAN NOT NULL DEFAULT false,
  region TEXT NOT NULL DEFAULT 'NA',
  seed INTEGER NOT NULL,
  biome TEXT NOT NULL,
  winner_player_id UUID REFERENCES public.player_profiles(player_id) ON DELETE SET NULL,
  participants_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  duration_sec REAL NOT NULL DEFAULT 0 CHECK (duration_sec >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_match_history_created
  ON public.match_history (created_at DESC);

CREATE TABLE IF NOT EXISTS public.fair_play_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_player_id UUID REFERENCES public.player_profiles(player_id) ON DELETE SET NULL,
  target_type TEXT NOT NULL CHECK (target_type IN ('player', 'level')),
  target_name TEXT NOT NULL CHECK (char_length(trim(target_name)) BETWEEN 1 AND 64),
  reason TEXT NOT NULL CHECK (char_length(trim(reason)) BETWEEN 2 AND 120),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_fair_play_reports_reporter
  ON public.fair_play_reports (reporter_player_id, created_at DESC);

-- Public-safe view for profiles (never exposes secret_token_hash)
CREATE OR REPLACE VIEW public.public_player_profiles AS
SELECT
  p.player_id,
  p.nickname,
  p.discriminator,
  p.full_handle,
  p.region,
  pr.ranked_rp,
  pr.peak_rp,
  pr.division,
  pr.best_score,
  pr.best_distance,
  pr.equipped_skin,
  p.created_at
FROM public.player_profiles p
LEFT JOIN public.player_progression pr ON pr.player_id = p.player_id;
