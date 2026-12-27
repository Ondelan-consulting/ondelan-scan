CREATE OR REPLACE FUNCTION public.save_item(p_id uuid, p_note text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.items (id, note)
  VALUES (p_id, pg_catalog . "coalesce" (p_note, ''));
  RETURN jsonb_build_object('ok', true);
END;
$$;

CREATE OR REPLACE FUNCTION public.pick_label(p_a text, p_b text)
RETURNS text
LANGUAGE sql
AS $$
  SELECT pg_catalog."nullif"(p_a, p_b);
$$;
