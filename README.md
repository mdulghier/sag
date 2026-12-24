# Secure Agent Gateway (SAG)

> [!CAUTION]
> **SAG is experimental. Do not use it in production.**
>
> Blood 0.0.19 is pre-alpha. SAG listens on `127.0.0.1` without TLS. Anyone who
> can connect directly to PostgreSQL with the same credentials can bypass the
> policy.

SAG is a PostgreSQL proxy written in Blood. Point an AI agent or any PostgreSQL
client at SAG. A JSON policy controls which tables and columns it can read or
change. SAG logs what ran and what it blocked.

In the shop example, the agent can change stock but can't set prices.

```text
20:34:14  EXECUTED     1.3     UPDATE 1, 0.6 ms
              │ UPDATE public.products SET stock = stock - 1 WHERE id = 1 RETURNING stock;
20:34:14  BLOCKED      1.4     UPDATE of public.products.price_cents is not allowed
              │ UPDATE public.products SET price_cents = 1 WHERE id = 1;
```

## Try the shop

You'll need Blood 0.0.19, Docker Compose for the database and `psql` to try
the queries. From the repository root, run

```sh
docker compose up -d --wait
blood build sag.main -o .blood/sag
.blood/sag examples/shop/policy.json
```

Leave SAG running. In another terminal, connect to its port, 6433.

```sh
psql postgresql://sag_agent:agent@127.0.0.1:6433/shop
```

Paste these into `psql`. You'll see three products, two customers and the
lamp's remaining stock of 11.

```sql
SELECT id, name, stock FROM public.products ORDER BY id;
SELECT name, notes FROM public.customers;
UPDATE public.products SET stock = stock - 1 WHERE id = 1 RETURNING stock;
```

These three should each return `SAG policy denied`. Watch the first terminal
for the reason.

```sql
UPDATE public.products SET price_cents = 1 WHERE id = 1;
SELECT password_hash FROM public.customers;
DELETE FROM public.orders;
```

The [shop schema](examples/shop/schema.sql) grants extra privileges so you
can see SAG enforce the policy. Port 55433 goes straight to PostgreSQL.

Quit `psql` with `\q`. Press Ctrl+C in the SAG terminal, then remove the
in-memory database.

```sh
docker compose down
```

## Write a policy

Copy [examples/shop/policy.json](examples/shop/policy.json) or start with
this smaller policy. It lets clients read three columns and change stock.

```json
{
  "listen_port": 6433,
  "postgres_port": 55433,
  "database": "shop",
  "user": "sag_agent",
  "tables": [
    { "name": "public.products", "select": ["id", "name", "stock"], "update": ["stock"] }
  ]
}
```

| Field | What to set |
| --- | --- |
| `listen_port` | Required. Local TCP port for clients. |
| `database`, `user` | Both required. Clients must request this database and role. |
| `postgres_port` | PostgreSQL's loopback port. Must differ from `listen_port`. |
| `postgres_socket` | Absolute path to the PostgreSQL Unix socket file. |
| `tables` | Optional list of table rules. |
| `reads`, `writes` | Optional lists of exact SQL statements. |

Set exactly one of `postgres_port` and `postgres_socket`. Database and role
names take 1–63 lowercase ASCII letters, digits or underscores. The role
can't be `postgres`.

### Table rules

Add one rule per `schema.table`. Omitted permissions default to denied.

- List columns under `select`, `insert` or `update`. Set `delete` to `true`
  to allow deletion. Updates and deletes can affect every row.
- Filters, expressions and `RETURNING` require `select` on every column they
  read. Even a filter can reveal a hidden value.
- Prefer names. `["*", "!password_hash"]` includes all other columns,
  **even future ones**. Selecting `*` requires `"select": ["*"]`.

The [parser](src/sql.blood) accepts one statement on one table, plain
column names, common operators, a few built-ins and one optional trailing
semicolon. Inserts need a column list and `VALUES`. Table aliases,
`table.column`, joins, subqueries, comments and `ON CONFLICT` need exact SQL.

Missing tables or columns, even misspelled exclusions, prevent login.
Reconnect clients after schema changes.

### Exact SQL

For a join, add a `reads` field to the policy.

```json
"reads": [
  "SELECT o.id, p.name FROM public.orders o JOIN public.products p ON p.id = o.product_id"
]
```

**Exact matches bypass table rules.** Copy the client's SQL exactly,
including case, spaces and comments. Omit semicolons. Qualify tables and
bind values through the driver with `$1`, `$2`, etc.

- `reads` accepts an uppercase `SELECT` followed by a space, or exactly
  `SHOW TRANSACTION ISOLATION LEVEL`.
- `writes` accepts `INSERT INTO`, `UPDATE` or `DELETE FROM` followed by a space.

SAG sets and verifies PostgreSQL's read-only mode unless the policy allows
writes. **One entry in `writes` or any insert, update or delete permission
removes this protection for the whole session.** Review every statement.
Even a `SELECT` can call a function that writes data.

## Read the audit log

SAG prints to standard output. Entry `1.3` is the third event on connection
one. To save the log, append `>> audit.log` to the SAG startup command.

| Result | Meaning |
| --- | --- |
| `EXECUTED` | PostgreSQL ran the statement. A batch can still roll back. |
| `BLOCKED` | SAG withheld the client's SQL. |
| `FAILED` | PostgreSQL returned an error. |
| `ROLLED BACK` | PostgreSQL undid earlier changes in the batch. |
| `UNKNOWN` | SAG lost the response. Check the database before retrying. |
| `REFUSED` | SAG or PostgreSQL rejected the login. |

Protect the log. It contains SQL and real parameter values, truncated at
1 KiB per parameter. Statements blocked during preparation have no values
yet. SAG closes the session if logging fails. The log isn't tamper-proof.

Policy denials return SQLSTATE `42501`. SAG sends a fixed syntax error to
abort any pending batch. PostgreSQL may log that error. Review its logs
separately.

## Use your own database

1. **Block direct access.** Run SAG under its own operating system account.
   Restrict the socket directory to PostgreSQL and SAG. In PostgreSQL's
   `pg_hba.conf`, match the database and role with a rule like
   `local shop sag_agent scram-sha-256`. Restrict other sockets. Disable TCP
   or reject the role over IPv4 and IPv6. Local processes can reach loopback.
2. **Limit privileges.** Use a dedicated non-owner login with SCRAM-SHA-256.
   SAG rejects elevated attributes and role memberships. Grant only `CONNECT`,
   schema `USAGE` and the table or column rights the policy allows. Review
   `PUBLIC`, revoke unnecessary `TEMP` and `CREATE`, and deny access to
   writable schemas and unreviewed functions.
3. **Check side effects.** SAG sees SQL text. Review triggers, foreign keys,
   views, functions and types for indirect access. Clients can bind any
   value. Isolate tenants with row-level security or scoped views.
4. **Protect the policy.** Prevent the agent from editing it. Pass its path
   to SAG and restart after edits. Separate read-only and write access
   with distinct gateways and roles.

### Connect an app

SAG relays SCRAM. Keep passwords out of the policy. This Node.js example
uses `pg` and expects the shop role's password in `PGPASSWORD`.

```js
import pg from 'pg'

const db = new pg.Client({
  host: '127.0.0.1', port: 6433, ssl: false,
  database: 'shop', user: 'sag_agent', password: process.env.PGPASSWORD,
})
await db.connect()
try {
  const result = await db.query('SELECT name, stock FROM public.products WHERE id = $1', [1])
  console.log(result.rows)
} finally {
  await db.end()
}
```

For JDBC on PostgreSQL 17, use
`jdbc:postgresql://127.0.0.1:6433/shop?sslmode=disable&assumeMinServerVersion=15`
to avoid extra startup SQL. Use `?` in Java and `$1` in the policy. SAG allows
empty validation queries. Add `SHOW TRANSACTION ISOLATION LEVEL` to `reads`
if your pool checks isolation.

## Limits

- Use a trusted host. SAG has no connection rate limiting or high availability.
  Each client gets a dedicated PostgreSQL session. Keep all pools combined
  within eight connections per gateway or expect SQLSTATE `53300`.
- The [protocol implementation](src/session.blood) supports PostgreSQL
  protocol 3.0, autocommit, simple queries and prepared statements with
  common built-in types. It flushes extended messages individually. No
  transaction control, DDL, `SET`, `COPY`, replication, cancellation or
  notifications.
- SAG rebuilds startup settings with UTF-8, ISO dates, `application_name=sag`
  and `search_path=pg_catalog`. PostgreSQL supplies time zone and floating-point
  precision. Client overrides are ignored.
- Timeouts are 10 seconds for login, 15 per statement, 30 per response
  exchange and 60 per client frame. Keep pool idle timeouts below 60 seconds.
  Frame limits are 1 MiB from clients and 8 MiB from PostgreSQL.
- Each session allows 64 open portals. Reconnect after 1,024 named parses
  or 16 MiB of named parse messages.

## Development

Run from the repository root. The live suite needs Docker, Node.js 22+ and
pnpm. It starts and removes its own PostgreSQL 17 container.

```sh
blood check
blood lint
blood test
pnpm install
pnpm test
```

To include the [JDBC test](tests/SagJdbc.java), set `SAG_JDBC_JAR` to the
driver's absolute path. Use a JDK that can run Java source files. Set
`SAG_JAVA` if `java` isn't on your path.
