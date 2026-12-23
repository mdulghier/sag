import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import pg from 'pg'

const root = fileURLToPath(new URL('..', import.meta.url))
const example = JSON.parse(readFileSync(join(root, 'tests/read-only.json')))
const shop = JSON.parse(readFileSync(join(root, 'examples/shop/policy.json')))
const binary = join(root, '.blood/sag')
const secret = () => randomBytes(24).toString('hex')
const denied = { code: '42501', message: /SAG policy denied/ }

async function cluster(t) {
  const password = secret()
  const docker = (...args) => execFileSync('docker', args, {
    encoding: 'utf8', env: { ...process.env, POSTGRES_PASSWORD: password }, timeout: 60000,
  }).trim()
  const id = docker('run', '--detach', '--rm', '--publish', '127.0.0.1::5432',
    '--env', 'POSTGRES_PASSWORD', '--env', 'POSTGRES_DB=' + example.database,
    '--env', 'POSTGRES_HOST_AUTH_METHOD=scram-sha-256', 'postgres:17-alpine')
  let admin
  t.after(async () => {
    try { await admin?.end() } finally { docker('stop', '--time', '2', id) }
  })
  const port = Number(docker('port', id, '5432/tcp').split(':').at(-1))
  assert.ok(port > 0)
  const base = { host: '127.0.0.1', port, database: example.database, ssl: false,
    connectionTimeoutMillis: 5000, query_timeout: 5000 }
  for (let i = 0; i < 80; i++) {
    admin = new pg.Client({ ...base, user: 'postgres', password })
    try { await admin.connect(); break } catch (error) {
      await admin.end()
      if (i === 79) throw error
      await sleep(250)
    }
  }
  const agent = { ...base, user: example.user, password: secret() }
  // Give the test role real UPDATE rights to prove that SAG is doing the blocking.
  await admin.query(`
    CREATE ROLE sag_agent LOGIN PASSWORD '${agent.password}';
    ALTER ROLE sag_agent SET DateStyle TO 'SQL, DMY';
    REVOKE TEMP ON DATABASE sag_demo FROM PUBLIC;
    CREATE TABLE public.items (id integer PRIMARY KEY, label text NOT NULL);
    INSERT INTO public.items VALUES (1, 'one'), (2, 'two');
    GRANT SELECT, UPDATE(label) ON public.items TO sag_agent;
    CREATE FUNCTION public.try_write() RETURNS void LANGUAGE sql AS
      $$ UPDATE public.items SET label = 'unsafe' WHERE id = 1 $$;
  `)
  return { admin, agent }
}

async function gateway(t, agent, overrides = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'sag-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'policy.json')
  writeFileSync(file, JSON.stringify({ ...example, listen_port: 0, postgres_port: agent.port, postgres_socket: '', ...overrides }))
  const child = spawn(binary, [file], { stdio: ['ignore', 'pipe', 'inherit'] })
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit')
      child.kill()
      await exited
    }
  })
  const [banner] = await once(child.stdout, 'data', { signal: AbortSignal.timeout(5000) })
  const port = Number(String(banner).split(':').at(-1))
  assert.ok(port > 0 && port !== agent.port)
  let log = ''
  child.stdout.setEncoding('utf8').on('data', text => { log += text })
  // Replies can reach the client just before their audit entry is printed.
  const audited = async pattern => {
    for (let i = 0; i < 100 && !pattern.test(log); i++) await sleep(20)
    assert.match(log, pattern)
  }
  return { ...agent, port, audited }
}

// The shop policy, on the test database.
const shopRules = ({ reads, tables }) => ({ reads, tables })

async function connect(t, config) {
  const client = new pg.Client(config)
  await client.connect()
  t.after(() => client.end())
  return client
}

test('SAG with disposable PostgreSQL 17', { timeout: 120000 }, async t => {
  const { admin, agent } = await cluster(t)
  const config = await gateway(t, agent)
  const all = 'SELECT id, label FROM public.items ORDER BY id'
  const byId = 'SELECT label FROM public.items WHERE id = $1'
  const update = 'UPDATE public.items SET label = $1 WHERE id = $2'
  const initial = [{ id: 1, label: 'one' }, { id: 2, label: 'two' }]
  console.log((await admin.query('SELECT version()')).rows[0].version)

  await t.test('relays SCRAM and rejects incorrect credentials, role and startup options', async () => {
    for (const [changes, error] of [
      [{ password: secret() }, { code: '28P01' }],
      [{ user: 'postgres' }, denied],
      [{ database: 'postgres' }, denied],
      [{ options: '-c default_transaction_read_only=off' }, denied],
    ]) {
      const client = new pg.Client({ ...config, ...changes })
      try { await assert.rejects(client.connect(), error) } finally { await client.end() }
    }
  })

  await t.test('refuses elevated logins and role memberships before accepting queries', async () => {
    for (const [grant, revoke] of [
      ['ALTER ROLE sag_agent CREATEDB', 'ALTER ROLE sag_agent NOCREATEDB'],
      ['GRANT pg_read_all_data TO sag_agent', 'REVOKE pg_read_all_data FROM sag_agent'],
    ]) {
      await admin.query(grant)
      const client = new pg.Client(config)
      try { await assert.rejects(client.connect(), denied) } finally {
        await client.end()
        await admin.query(revoke)
      }
    }
  })

  await t.test('read-only PostgreSQL session also blocks a mistakenly approved mutating function', async t => {
    const sql = 'SELECT public.try_write()'
    const client = new pg.Client(await gateway(t, agent, { reads: [sql] }))
    await client.connect()
    try { await assert.rejects(client.query(sql), { code: '25006' }) } finally { await client.end() }
    assert.deepEqual((await admin.query(all)).rows, initial)
  })

  await t.test('simple and prepared reads, quoted bind values and connection reuse', async t => {
    const client = await connect(t, config)
    const session = await client.query("SELECT current_user, current_setting('transaction_read_only') AS read_only")
    assert.deepEqual(session.rows, [{ current_user: 'sag_agent', read_only: 'on' }])
    assert.deepEqual((await client.query(all)).rows, initial)
    for (const { id, label } of initial) {
      const result = await client.query({ name: 'lookup', text: byId, values: [id] })
      assert.deepEqual(result.rows, [{ label }])
    }
    assert.equal((await client.query('SELECT id FROM public.items WHERE label = $1',
      ["one'; DROP TABLE public.items; --"])).rowCount, 0)
    await assert.rejects(client.query(byId, ['invalid integer']), { code: '22P02' })
    assert.deepEqual((await client.query(all)).rows, initial)
  })

  await t.test('denies unapproved SQL and survives simple and extended errors', async t => {
    const client = await connect(t, config)
    for (const sql of [
      'DELETE FROM public.items', 'DROP TABLE public.items', 'SELECT 1;',
      'SELECT 1; DELETE FROM public.items', 'WITH d AS (DELETE FROM public.items RETURNING *) SELECT * FROM d',
      'SET ROLE postgres', 'BEGIN READ WRITE',
    ]) await assert.rejects(client.query(sql), denied)
    await assert.rejects(client.query(update, ['oops', 1]), denied)
    await assert.rejects(client.query({ name: 'bad', text: 'DELETE FROM public.items WHERE id = $1', values: [1] }), denied)
    assert.deepEqual((await client.query(byId, [1])).rows, [{ label: 'one' }])
    assert.deepEqual((await admin.query(all)).rows, initial)
  })

  await t.test('serves eight simultaneous sessions and promptly rejects overflow', async t => {
    const clients = await Promise.all(Array.from({ length: 8 }, () => connect(t, config)))
    const extra = new pg.Client({ ...config, connectionTimeoutMillis: 2000 })
    try { await assert.rejects(extra.connect(), { code: '53300' }) } finally { await extra.end() }
    await Promise.all(clients.map(async c => assert.deepEqual((await c.query(all)).rows, initial)))
  })

  await t.test('JDBC validation, prepared reads and denied writes on one connection', {
    skip: process.env.SAG_JDBC_JAR ? false : 'Set SAG_JDBC_JAR to include JDBC',
  }, () => {
    execFileSync(process.env.SAG_JAVA ?? 'java', [
      '-cp', process.env.SAG_JDBC_JAR, join(root, 'tests/SagJdbc.java'), String(config.port),
    ], { env: { ...process.env, SAG_TEST_PASSWORD: agent.password }, timeout: 20000, stdio: 'inherit' })
  })

  await t.test('private Unix socket upstream with no TCP fallback', async t => {
    // Docker Desktop publishes TCP. Bridge the test socket to the same real database.
    const dir = mkdtempSync(join(tmpdir(), 'sag-'))
    const path = join(dir, '.s.PGSQL.5432')
    const bridge = createServer(front => {
      const back = createConnection(agent.port, agent.host)
      front.pipe(back).pipe(front)
      front.on('error', () => back.destroy())
      back.on('error', () => front.destroy())
    })
    bridge.listen(path)
    await once(bridge, 'listening')
    try {
      const local = new pg.Client(await gateway(t, agent, { postgres_socket: path, postgres_port: 0 }))
      await local.connect()
      try { assert.deepEqual((await local.query(all)).rows, initial) } finally { await local.end() }
    } finally {
      bridge.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  await t.test('a second policy allows one update while blocking other changes', async t => {
    const writer = new pg.Client(await gateway(t, agent, { writes: [update] }))
    await writer.connect()
    try {
      assert.equal((await writer.query(update, ['updated', 1])).rowCount, 1)
      await assert.rejects(writer.query('UPDATE public.items SET label = $1', ['all']), denied)
      await assert.rejects(writer.query('DROP TABLE public.items'), denied)
      assert.deepEqual((await admin.query(all)).rows, [{ id: 1, label: 'updated' }, initial[1]])
    } finally { await writer.end() }
  })

  await t.test('table rules allow some columns and block others, and the audit log shows both', async t => {
    await admin.query(readFileSync(join(root, 'examples/shop/schema.sql'), 'utf8'))
    const guarded = await gateway(t, agent, shopRules(shop))
    const client = new pg.Client(guarded)
    await client.connect()
    try {
      const setStock = 'UPDATE public.products SET stock = $1 WHERE id = $2'
      const blocked = reason => ({ code: '42501', message: 'SAG policy denied: ' + reason })

      assert.equal((await client.query(setStock, [7, 1])).rowCount, 1)
      await guarded.audited(/EXECUTED +1\.1 +UPDATE 1, [\d.]+ ms\n +│ UPDATE public\.products SET stock = \$1 WHERE id = \$2\n +│ \$1 = '7'  \$2 = '1'\n/)

      await assert.rejects(client.query('UPDATE public.products SET price_cents = $1', [1]),
        blocked('UPDATE of public.products.price_cents is not allowed'))
      await guarded.audited(/BLOCKED +1\.2 +UPDATE of public\.products\.price_cents is not allowed\n +│ UPDATE public\.products SET price_cents = \$1\n/)

      await assert.rejects(client.query('UPDATE public.customers SET name = $1', ['Eve']), denied)
      await assert.rejects(client.query('SELECT * FROM public.customers'), denied)
      await assert.rejects(client.query("SELECT name FROM public.customers WHERE password_hash LIKE 'hash-a%'"), denied)
      await assert.rejects(client.query('SELECT amount_cents FROM public.payments'), denied)
      await assert.rejects(client.query('DELETE FROM public.orders'), denied)
      assert.deepEqual((await client.query('SELECT name, notes FROM public.customers WHERE id = 1;')).rows, [{ name: 'Ada', notes: '' }])
      assert.equal((await client.query(shop.reads[0])).rowCount, 2)

      const insert = 'INSERT INTO public.orders (customer_id, product_id, quantity) VALUES ($1, $2, $3)'
      await assert.rejects(client.query(insert, [1, 2, 0]), { code: '23514' })
      await guarded.audited(/FAILED +1\.\d+ +23514 .*\n +│ INSERT INTO public\.orders/)
      assert.deepEqual((await admin.query('SELECT stock, price_cents FROM public.products WHERE id = 1')).rows,
        [{ stock: 7, price_cents: 4900 }])
    } finally { await client.end() }
  })

  await t.test('the audit log reports changes undone by a later statement in the batch', async t => {
    const guarded = await gateway(t, agent, shopRules(shop))
    const client = new pg.Client(guarded)
    await client.connect()
    try {
      // Two statements with one Sync, as a pipelining driver sends them.
      await assert.rejects(new Promise((resolve, reject) => {
        const ignore = () => {}
        client.query({
          submit(wire) {
            for (const text of ['UPDATE public.products SET stock = 0', 'UPDATE public.products SET price_cents = 0']) {
              wire.parse({ text })
              wire.bind({})
              wire.execute({})
            }
            wire.sync()
          },
          handleCommandComplete: ignore, handleError: reject, handleReadyForQuery: resolve,
        })
      }), denied)
      await guarded.audited(/EXECUTED +1\.1 +UPDATE 3[^]*BLOCKED +1\.2 [^]*ROLLED BACK +1\.3 +changes made by 1\.1 were undone/)
      assert.equal((await admin.query('SELECT stock FROM public.products WHERE id = 1')).rows[0].stock, 7)
    } finally { await client.end() }
  })

  await t.test('refuses sessions when a rule names a column that does not exist', async t => {
    const guarded = await gateway(t, agent, { tables: [{ name: 'public.products', update: ['*', '!prise_cents'] }] })
    const client = new pg.Client(guarded)
    try { await assert.rejects(client.connect(), denied) } finally { await client.end() }
    await guarded.audited(/REFUSED +1\.1 +connection: the policy names a table or column that does not exist/)
  })
})
