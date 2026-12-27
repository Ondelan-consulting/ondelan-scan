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
  SELECT COALESCE(
    p_id IS NOT NULL
    AND (
      false
      OR (SELECT public.item_user_role(p_id)) = 'editor'
    ),
    false
  )
$$;

CREATE OR REPLACE FUNCTION public.auth_is_item_member(p_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.item_roles AS r
    WHERE r.item_id = p_id
      AND r.profile_id = (SELECT auth.uid())
  )
$$;

CREATE OR REPLACE FUNCTION public.publish_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT COALESCE(public.auth_can_write_item(p_id), false) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
  UPDATE public.items SET published = true WHERE id = p_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.flag_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF public.auth_can_write_item(p_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'forbidden';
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
  IF public.auth_can_write_item(p_id) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.touch_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT public.auth_is_item_member(p_id) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
  UPDATE public.items SET touched = true WHERE id = p_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.skip_missing(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  PERFORM 1 FROM public.items WHERE id = p_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.paren_coalesce_item(p_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NOT COALESCE((SELECT public.auth_can_write_item(p_id)), false) THEN
    RAISE EXCEPTION 'not_found';
  END IF;
END;
$$;
