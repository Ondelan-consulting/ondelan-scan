CREATE TABLE public.items (
  id uuid PRIMARY KEY,
  payload jsonb
);

CREATE TABLE public.notes (
  id uuid PRIMARY KEY,
  body jsonb NOT NULL CHECK (octet_length(body::text) < 65536)
);

CREATE OR REPLACE FUNCTION public.save_item(p_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.items (id, payload) VALUES (p_id, p_payload)
  ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload;
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.save_item(uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.save_item(uuid, jsonb) TO authenticated;

CREATE OR REPLACE FUNCTION public.save_note(p_id uuid, p_data jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.notes (id, body) VALUES (p_id, p_data);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.save_note(uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.save_note(uuid, jsonb) TO authenticated;

CREATE OR REPLACE FUNCTION public.save_settings(p_id uuid, p_settings jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF jsonb_typeof(p_settings) <> 'object' OR NOT (p_settings ?& ARRAY['theme']) THEN
    RETURN jsonb_build_object('ok', false);
  END IF;
  INSERT INTO public.items (id, payload) VALUES (p_id, p_settings);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.save_settings(uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.save_settings(uuid, jsonb) TO authenticated;

CREATE OR REPLACE FUNCTION public.validate_payload(p_payload jsonb)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT length(p_payload::text) < 4096;
$$;

CREATE OR REPLACE FUNCTION public.save_checked(p_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.validate_payload(p_payload) THEN
    RETURN jsonb_build_object('ok', false);
  END IF;
  INSERT INTO public.items (id, payload) VALUES (p_id, p_payload);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.save_checked(uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.save_checked(uuid, jsonb) TO authenticated;
