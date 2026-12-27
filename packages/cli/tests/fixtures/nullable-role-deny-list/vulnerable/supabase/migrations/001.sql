CREATE OR REPLACE FUNCTION public.publish_item(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF public.current_user_org_role(p_org) NOT IN ('owner', 'admin') THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  INSERT INTO public.items (org_id, published) VALUES (p_org, true);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.publish_item(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.publish_item(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.export_item(p_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF public.current_user_event_role(p_id) IN ('viewer', 'guest') THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  INSERT INTO public.items (id) VALUES (p_id);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.export_item(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.export_item(uuid) TO authenticated;
