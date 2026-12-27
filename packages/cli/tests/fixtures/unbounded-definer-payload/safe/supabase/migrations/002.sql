CREATE OR REPLACE FUNCTION public.save_item(p_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF octet_length(p_payload::text) > 65536 THEN
    RETURN jsonb_build_object('ok', false, 'code', 'too_large');
  END IF;
  INSERT INTO public.items (id, payload) VALUES (p_id, p_payload)
  ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload;
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.save_item(uuid, jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.save_item(uuid, jsonb) TO service_role;
