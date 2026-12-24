CREATE TABLE public.messages (
  id uuid PRIMARY KEY,
  body text
);

CREATE TABLE public.billing_events (
  id uuid PRIMARY KEY,
  amount integer
);

CREATE TABLE public.profiles (
  id uuid PRIMARY KEY,
  user_id uuid
);
