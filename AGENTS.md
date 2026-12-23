SAG is a PostgreSQL proxy written in Blood. See [README.md](README.md).

- `src/`: the gateway and its Blood tests (`*_tests.blood`)
- `tests/`: the live suite, which runs real clients against PostgreSQL in Docker
- `examples/shop/`: the example policy and database, started by `compose.yaml`

Before editing Blood code, read `~/.blood/toolchains/v0.0.19/share/skill/SKILL.md`
and run `blood guide` for syntax. `blood guide std` lists the standard library.

Run commands from the repository root. Use `blood test` while iterating.
Before finishing, run `blood check`, `blood lint` and `pnpm test`. The last one
builds the binary and needs Docker and `pnpm install`.
