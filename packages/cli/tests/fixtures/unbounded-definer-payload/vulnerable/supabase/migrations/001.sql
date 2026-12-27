CREATE TABLE public.items (
  id uuid PRIMARY KEY,
  payload jsonb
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
