CREATE TABLE public.profiles (id uuid PRIMARY KEY, email text);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "open_read" ON public.profiles
  FOR SELECT TO anon
  USING (true);
CREATE POLICY "open_write" ON public.profiles
  FOR ALL TO public
  WITH CHECK (true);
