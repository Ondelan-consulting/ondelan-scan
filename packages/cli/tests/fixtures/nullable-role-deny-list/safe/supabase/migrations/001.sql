CREATE OR REPLACE FUNCTION public.publish_item(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_role text;
BEGIN
  v_role := public.get_role(p_org);
  IF v_role IS NULL OR v_role NOT IN ('owner', 'admin') THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  INSERT INTO public.items (org_id, published) VALUES (p_org, true);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.publish_item(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.publish_item(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.flag_readonly(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  -- Positive membership list used as an allow-path, not a NULL bypass deny list.
  IF public.get_role(p_org) IN ('viewer') THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  IF NOT COALESCE(public.is_org_admin(p_org), false) THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  INSERT INTO public.items (org_id, published) VALUES (p_org, true);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.flag_readonly(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.flag_readonly(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.is_org_admin(p_org uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT public.get_role(p_org) IN ('owner', 'admin');
$$;
