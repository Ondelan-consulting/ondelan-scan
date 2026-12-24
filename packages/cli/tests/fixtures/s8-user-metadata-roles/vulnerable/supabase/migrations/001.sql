CREATE POLICY "admin_all" ON public.profiles
  FOR ALL TO authenticated
  USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
