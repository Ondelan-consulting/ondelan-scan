CREATE OR REPLACE FUNCTION public.publish_item(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  -- Do not treat current_user_org_role(p_org) IN ('viewer') as a deny list.
  IF NOT COALESCE(public.is_org_admin(p_org), false) THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  INSERT INTO public.items (org_id, published) VALUES (p_org, true);
  RETURN jsonb_build_object('ok', true);
END;
$$;

CREATE OR REPLACE FUNCTION public.is_org_admin(p_org uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT public.current_user_org_role(p_org) IN ('owner', 'admin');
$$;
