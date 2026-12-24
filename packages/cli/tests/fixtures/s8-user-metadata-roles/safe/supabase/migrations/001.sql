CREATE POLICY "own" ON public.profiles
  FOR SELECT TO authenticated
  USING (id = (SELECT auth.uid()));
