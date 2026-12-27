CREATE OR REPLACE FUNCTION public.publish_item(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF public.get_role(p_org) NOT IN ('owner', 'admin') THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  INSERT INTO public.items (org_id, published) VALUES (p_org, true);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.publish_item(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.publish_item(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.archive_item(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_role text;
BEGIN
  v_role := public.user_role(p_org);
  IF NOT (v_role IN ('owner', 'admin')) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
  UPDATE public.items SET archived = true WHERE org_id = p_org;
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.archive_item(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.archive_item(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.invite_member(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_role text;
BEGIN
  v_role := (SELECT public.get_role(p_org));
  IF v_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
  INSERT INTO public.invites (org_id) VALUES (p_org);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.invite_member(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.invite_member(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.kick_member(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_role text;
BEGIN
  SELECT public.get_role(p_org) INTO v_role;
  IF v_role NOT IN ('owner', 'admin') THEN
    RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
  END IF;
  DELETE FROM public.members WHERE org_id = p_org;
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.kick_member(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.kick_member(uuid) TO authenticated;

CREATE OR REPLACE FUNCTION public.declare_member(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_role text := (SELECT public.get_role(p_org));
BEGIN
  IF v_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
  INSERT INTO public.invites (org_id) VALUES (p_org);
  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.declare_member(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.declare_member(uuid) TO authenticated;
