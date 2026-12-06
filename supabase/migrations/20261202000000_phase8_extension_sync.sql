-- Phase 8.5: Opt-in Extension Pairing & Browsing History Sync Schema

CREATE TABLE IF NOT EXISTS public.extension_devices (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  device_name TEXT NOT NULL DEFAULT 'Chrome Browser',
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  last_seen_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_extension_devices_user_status
  ON public.extension_devices(user_id, status);

CREATE TABLE IF NOT EXISTS public.extension_pairing_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_extension_pairing_codes_user_created
  ON public.extension_pairing_codes(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.website_visit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  device_id UUID REFERENCES public.extension_devices(id) ON DELETE SET NULL,
  event_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  normalized_url TEXT,
  page_title TEXT,
  visited_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  risk_score INTEGER CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),
  risk_category TEXT NOT NULL DEFAULT 'UNKNOWN',
  detection_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  scan_status TEXT NOT NULL DEFAULT 'completed' CHECK (
    scan_status IN ('completed', 'incomplete', 'failed', 'unavailable', 'not_yet_scanned')
  ),
  engine_version TEXT NOT NULL DEFAULT '8.3',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_website_visit_events_user_event
  ON public.website_visit_events(user_id, event_id);

CREATE INDEX IF NOT EXISTS idx_website_visit_events_user_visited
  ON public.website_visit_events(user_id, visited_at DESC);

CREATE INDEX IF NOT EXISTS idx_website_visit_events_user_domain
  ON public.website_visit_events(user_id, domain);

CREATE TABLE IF NOT EXISTS public.user_privacy_settings (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  website_history_sync_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  full_url_sync_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  retention_days INTEGER NOT NULL DEFAULT 30 CHECK (retention_days IN (7, 30, 90, 365)),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable Row Level Security
ALTER TABLE public.extension_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.extension_pairing_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.website_visit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_privacy_settings ENABLE ROW LEVEL SECURITY;

-- Strict User-Scoped RLS Policies
CREATE POLICY "Users can view own extension devices"
  ON public.extension_devices FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can update own extension devices"
  ON public.extension_devices FOR UPDATE
  USING (auth.uid() = user_id);

CREATE POLICY "Users can delete own extension devices"
  ON public.extension_devices FOR DELETE
  USING (auth.uid() = user_id);

-- Never expose token_hash to authenticated/anon direct table reads
REVOKE SELECT (token_hash) ON public.extension_devices FROM authenticated, anon;

CREATE POLICY "Users can view own pairing codes"
  ON public.extension_pairing_codes FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can view own website visits"
  ON public.website_visit_events FOR SELECT
  USING (auth.uid() = user_id);

CREATE POLICY "Users can delete own website visits"
  ON public.website_visit_events FOR DELETE
  USING (auth.uid() = user_id);

CREATE POLICY "Users can manage own privacy settings"
  ON public.user_privacy_settings FOR ALL
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);
