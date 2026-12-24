CREATE TABLE IF NOT EXISTS "public"."notes" (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  org_id uuid,
  body text
);
ALTER TABLE ONLY "public"."notes" ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users can read own notes" ON public.notes
  FOR SELECT TO authenticated
  USING (is_org_member(org_id) AND user_id = (SELECT auth.uid()));

CREATE POLICY own_notes_insert ON public.notes
  FOR INSERT
  WITH CHECK (user_id = (SELECT auth.uid()));

CREATE TABLE private.internal_jobs (
  id uuid PRIMARY KEY,
  payload jsonb
);
