CREATE OR REPLACE FUNCTION public.current_user_item_role(p_id uuid)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT r.role
  FROM public.item_roles AS r
  WHERE r.item_id = p_id
    AND r.profile_id = (SELECT auth.uid())
  LIMIT 1
$$;

CREATE OR REPLACE FUNCTION public.auth_can_write_item(p_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT
    p_id IS NOT NULL
    AND (
      false
      OR (SELECT public.current_user_item_role(p_id)) = 'editor'
    )
$$;

CREATE OR REPLACE FUNCTION public.publish_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_can_write_item(p_id) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
  UPDATE public.items SET published = true WHERE id = p_id;
END;
$$;

CREATE OR REPLACE FUNCTION private.require_item_write(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_can_write_item(p_id) THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.approve_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_ok boolean;
BEGIN
  v_ok := public.auth_can_write_item(p_id);
  IF NOT v_ok THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.auth_can_read_item(p_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT public.current_user_item_role(p_id) IN ('editor', 'viewer')
$$;

CREATE OR REPLACE FUNCTION public.list_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_can_read_item(p_id) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.auth_is_agency_item(p_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT (SELECT o.kind FROM public.orgs AS o WHERE o.id = p_id) = 'agency'
$$;

CREATE OR REPLACE FUNCTION public.touch_agency_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_is_agency_item(p_id) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;
