CREATE POLICY "anon can upload"
  ON storage.objects
  FOR INSERT
  TO anon
  WITH CHECK (true);
