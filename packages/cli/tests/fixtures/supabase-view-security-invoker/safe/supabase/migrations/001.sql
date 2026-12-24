CREATE VIEW public.profile_emails
  WITH (security_invoker = true) AS
  SELECT id, email FROM public.profiles;
