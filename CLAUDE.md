# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Traefik middleware plugin (Yaegi-interpreted Go, so no `unsafe`, no cgo, and
generics/stdlib usage is constrained by what Yaegi supports) that implements
fail2ban-style IP banning, plus static allow/deny lists and URL-regexp
allow/block rules. It is imported by Traefik at runtime via
`github.com/tomMoulard/fail2ban` — see `.traefik.yml` for the plugin manifest
and default `testData`.

## Commands

```bash
make lint          # go tool goreleaser check && go tool golangci-lint run
make test          # go test -cover -race -tags DEBUG,TEST ./...
make build         # go tool goreleaser build --clean --single-target --snapshot
make spell         # go tool misspell -error -locale=US -w **.md
make vulncheck     # go tool govulncheck ./...
make ci            # tidy + all (spell, lint, build, test) + vulncheck
make yaegi_test     # vendors deps, then runs the plugin through Yaegi (mirrors how Traefik loads it)
```

- Run a single test: `go test -race -tags DEBUG,TEST -run TestName ./pkg/...`
- Tools (goreleaser, golangci-lint, misspell, govulncheck) are declared in `go.mod`'s `tool` block and invoked via `go tool <name>`, not installed globally.
- `docker compose up` runs a local Traefik + whoami + Redis instance wired to this plugin for manual/e2e testing (see `docker-compose.yml`, `ci/yamls/traefik-ci.yaml`).
- `ci/scripts/*.sh` + `ci/yamls/*.yaml` drive the e2e suite (`no-rules`, `local-banned`, `local-whited`) run against a real Traefik binary in CI.
- `make test-redis` (`REDIS_TEST_ADDR` env var, default `localhost:6379`) runs the Redis-backed store's integration tests (build tag `redis_integration`) against a real Redis, e.g. `docker run --rm -d -p 6379:6379 redis:7-alpine`. This suite self-skips (not run by `make test`/`make ci`) and has its own CI job (`.github/workflows/main.yml`) with a `redis:7-alpine` service container.

## Architecture

Request flow is a hand-rolled middleware chain (`pkg/chain`), not `net/http`'s
own chaining, because most stages need to short-circuit *without* calling the
wrapped handler (a ban should respond immediately, not reach the backend).

1. **`fail2ban.go` (`New`)** builds everything from `Config` and wires the
   chain in a fixed order. Each stage is either:
   - a `chain.ChainHandler`: `ServeHTTP(w, r) (*chain.Status, error)` — used for
     every stage except the final status-code check, or
   - a normal `http.Handler` for the trailing status-code stage (it must call
     the real backend and inspect the response, which the `Status`-returning
     shape can't express).
2. **`pkg/chain`** runs the handlers in order. A `*Status{Return: true}` stops
   the chain and writes `429`; `*Status{Break: true}` stops evaluating
   further handlers but still calls the final handler (backend or status
   stage). Any handler error is logged and the chain fails open — it proceeds
   to the final handler rather than blocking. IP extraction failure follows
   the same fail-open policy: available > strictly enforced.
3. **Chain order matters**: denylist → allowlist → URL-regexp deny (also
   feeds fail2ban's counters) → URL-regexp allow → fail2ban ban check. The
   trailing status-code handler (if `statuscode` is configured) wraps the
   real backend call via `chain.WithStatus`, so it always runs *after* the
   chain and is the one place that both calls `next` and inspects the
   response.
4. **`pkg/data`** resolves the client IP once per request (from
   `SourceCriterion.RequestHeaderName` if configured, else `r.RemoteAddr`,
   falling back to `RemoteAddr` with a warning if the header is absent or
   invalid) and stores it in the request context. Every downstream handler
   reads it via `data.GetData(r)` instead of re-deriving it.
5. **`pkg/fail2ban`** holds the ban state behind a `pkg/fail2ban/store.Store`
   interface (`Get`/`Update`/`Close`), not a raw map — `Update` is a
   read-modify-write keyed by IP, atomic per backend. Two default
   implementations: `store/memory` (mutex+map, default, unbounded/no TTL)
   and `store/redisstore` (see point 10). The ban-decision branching itself
   lives in pure, store-independent functions (`decideShouldAllow`,
   `decideIsNotBanned`) so it's testable without any store. Three entry
   points on `Fail2Ban`:
   - `ShouldAllow` (used by the status-code handler): increments the failure
     counter as it evaluates — call only when a request should count as a
     retry.
   - `IsNotBanned` (used by `pkg/fail2ban/handler`): read-only ban check, does
     not consume a retry.
   - `Ban` (used by `pkg/url/deny`): unconditional deny-write, bypassing the
     counting logic of the two methods above, for URL-regexp-triggered bans.
   All three fail open (log + return "allowed"/no-op) if the store returns an
   error, e.g. Redis becoming unreachable at runtime.
6. **`pkg/ipchecking`** implements CIDR/IP matching (`NetIPs.Contains`) shared
   by allowlist, denylist, and fail2ban's own allowlist bypass.
7. **`pkg/rules.TransformRule`** converts the YAML-facing `Rules` (smart
   duration strings like `"3h"`, raw regexp strings) into `RulesTransformed`
   (parsed `time.Duration`, compiled `*regexp.Regexp`, regexps split into
   `URLRegexpAllow`/`URLRegexpBan` by their `mode` field) once at plugin
   construction time — request handling never reparses config.
8. **`allowlist`/`denylist` vs deprecated `whitelist`/`blacklist`**: `Config`
   carries both; `New` merges the deprecated fields into the current ones
   with a warning log rather than erroring, to stay backward compatible.
9. **`pkg/logger`** wraps structured logging with `With*` field helpers
   (`WithIP`, `WithReason`, `WithStatusCode`, etc.); block events are logged
   through it when `EnableBlockLogs` is true (default), from whichever
   handler performed the block.
10. **`pkg/fail2ban/store/redisstore`** is the optional Redis-backed
    `store.Store`, enabled via `Config.Redis.Address` (root `fail2ban.go`'s
    `New` picks it over `store/memory` when set). It's a hand-rolled RESP2
    client (`client.go`/`resp.go`, stdlib-only: `net`, `bufio`, `strconv`,
    `hash/fnv`) — no third-party Redis library, since Yaegi compatibility
    for one isn't guaranteed. `Store.Update` does a plain `GET` then
    `SET ... EX ...` (no Lua/EVAL, no transactions), guarded by an
    in-process sharded `sync.Mutex` keyed by IP so concurrent requests
    within one plugin instance never race; a small, self-healing race
    window remains only *across* independent Traefik instances sharing the
    same Redis keyspace — an accepted tradeoff for a simpler client.
    `IPViewed` is (de)serialized via `ipchecking.(IPViewed).Encode`/
    `DecodeIPViewed` (`"viewedUnixMilli:count:denied"`, no reflection).
    Keys are namespaced `fail2ban:<listName>:<ip>`; `listName` defaults to
    the Traefik middleware instance name (the 4th `New` param) unless
    `Config.Redis.ListName` overrides it — same name across instances
    shares a ban list, different names isolate it. `redisstore.New` PINGs
    once at construction (fails plugin load on a bad address, i.e. fails
    *closed* on misconfiguration); any error from a later `Get`/`Update`
    call is surfaced to `Fail2Ban`, which fails *open* (see point 5) —
    Redis going down after a successful start never blocks traffic.

Because this plugin runs inside Yaegi (Traefik's Go interpreter) in
production, avoid introducing dependencies or stdlib features Yaegi can't
interpret — `make yaegi_test` is the way to catch this locally.

## Linting notes

`.golangci.yml` enables effectively all linters with a short disable list.
Notably `testpackage` is restricted to allow only the `fail2ban` package to
use internal test packages — new `_test.go` files elsewhere should use
external test packages unless explicitly added to that allowlist.
