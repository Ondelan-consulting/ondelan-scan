CREATE TABLE public.profiles (
  id uuid PRIMARY KEY,
  email text,
  full_name text
);
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid,
  amount integer
);
