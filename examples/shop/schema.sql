CREATE TABLE public.products (
  id integer PRIMARY KEY, name text NOT NULL, stock integer NOT NULL, price_cents integer NOT NULL);
CREATE TABLE public.customers (
  id integer PRIMARY KEY, name text NOT NULL, notes text NOT NULL DEFAULT '', password_hash text NOT NULL);
CREATE TABLE public.orders (
  id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, customer_id integer NOT NULL REFERENCES public.customers,
  product_id integer NOT NULL REFERENCES public.products, quantity integer NOT NULL CHECK (quantity > 0),
  status text NOT NULL DEFAULT 'new');
CREATE TABLE public.payments (
  id integer PRIMARY KEY, order_id integer NOT NULL, amount_cents integer NOT NULL);

INSERT INTO public.products VALUES (1, 'Lamp', 12, 4900), (2, 'Desk', 3, 24900), (3, 'Chair', 8, 12900);
INSERT INTO public.customers VALUES (1, 'Ada', '', 'hash-a'), (2, 'Linus', 'prefers email', 'hash-l');
INSERT INTO public.orders (customer_id, product_id, quantity) VALUES (1, 1, 2), (2, 3, 1);
INSERT INTO public.payments VALUES (1, 1, 9800);

-- Too generous on purpose, so the example shows SAG doing the blocking. In real
-- use, grant only what the policy allows.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sag_agent;
