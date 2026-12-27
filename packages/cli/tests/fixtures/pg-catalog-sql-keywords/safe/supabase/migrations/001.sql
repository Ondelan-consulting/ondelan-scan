CREATE OR REPLACE FUNCTION public.save_item(p_id uuid, p_note text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  -- Historical body used pg_catalog.coalesce(p_note, '') and crashed.
  INSERT INTO public.items (id, note)
  VALUES (p_id, pg_catalog.coalesce(p_note, ''));
  RETURN jsonb_build_object('ok', true);
END;
$$;
