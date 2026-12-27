CREATE OR REPLACE FUNCTION public.item_user_role(p_id uuid)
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
      OR (SELECT public.item_user_role(p_id)) = 'editor'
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
  SELECT public.item_user_role(p_id) IN ('editor', 'viewer')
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

CREATE OR REPLACE FUNCTION public.wrap_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT (public.auth_can_write_item(p_id)) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.select_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT (SELECT public.auth_can_write_item(p_id)) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.skip_next_if_deny(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_can_write_item(p_id) THEN
    NULL;
  END IF;
  IF true THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.declare_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_ok boolean := public.auth_can_write_item(p_id);
BEGIN
  IF NOT v_ok THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.case_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_label text;
BEGIN
  IF NOT public.auth_can_write_item(p_id) THEN
    v_label := CASE WHEN p_id IS NULL THEN 'missing' ELSE 'present' END;
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.lock_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_can_write_item(p_id) THEN
    PERFORM 1 FROM public.items WHERE id = p_id FOR UPDATE;
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;
