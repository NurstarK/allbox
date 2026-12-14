# Spec

One CLI (`allbox`) and one Python library (`allbox`) to create, use and delete sandboxes on many
providers, with the same safety rules on every one of them.

## Architecture

```
 allbox CLI  /  MCP server  /  library users
            |
          Client (core.py)  -- guard.py (owner labels, refuse foreign, TTL, cost cap)
            |                -- ledger.py (JSONL owner ledger, file lock)
            |                -- router.py (route: pick a provider)
            |                -- reaper.py (detached TTL reaper) + `allbox reap`
            |                -- keys.py (key resolution, scrubbing)
          Registry (registry.py)
            |-- built-in providers: allbox/providers/<name>.py, called in-process
            |-- external plug-ins: any executable `allbox-provider-<name>` on PATH (any language)
```

Every surface (CLI, MCP, library) goes through `Client`, so the safety rules can not be skipped by
picking another entry point. Providers know nothing of owners, ledgers or caps: they answer ops.

Files:

| file | what |
|---|---|
| `allbox/__init__.py` | `NAME`, `CLI` and the names derived from them (env prefix, label keys, plug-in prefix) |
| `contract.py` | ops, error kinds, `Capabilities`, `Price`, `Provider` base class, helpers |
| `plugin.py` | the JSON protocol, both sides: `serve()` for plug-ins, `ExternalProvider` for the host |
| `registry.py` | built-in table, PATH scan, config overrides, key lookup |
| `core.py` | `Client`: create, exec, put, get, ls, rm, extend, cost, route, providers, reap, doctor |
| `guard.py` | labels, ownership checks, TTL and size rules, cost cap |
| `ledger.py` | the owner ledger |
| `reaper.py` | the detached TTL reaper process |
| `router.py` | requirement matching and the routing order |
| `keys.py` | key sources and scrubbing |
| `config.py` | XDG paths, config file, owner id |
| `cli.py` | the `allbox` command |
| `providers/*.py` | one file per provider |

## Provider plug-in contract

A provider answers **ops**. Each op takes one JSON object and returns one JSON object.

- **Built-in** providers subclass `contract.Provider` and implement `op_<name>(req) -> dict`
  (`op_exec(req, on_output=None)` may stream). They run in-process.
- **External** plug-ins are executables called as `<exe> <op>`: request JSON on stdin, one response JSON
  line on stdout, exit 0. Found as `allbox-provider-<name>` on PATH, or set by config
  `providers.<name>.plugin = "/path"`. Python plug-ins can reuse `allbox.plugin.serve_env(MyProvider)`.
- Every built-in also runs as a plug-in: `python -m allbox.plugin <name> <op>` (used by the
  contract tests, and handy to debug a provider by hand).

Plug-in process env:

| env | value |
|---|---|
| `ALLBOX_SECRET` | the provider key (never on argv; empty for `auth = cli/none`) |
| `ALLBOX_CONFIG_JSON` | the provider's `options` table from config, as JSON |

Nothing else of the host env gets in but a short allow list (`PATH`, `HOME`, `LANG`, `LC_*`, `TERM`, `TZ`, `TMPDIR`,
`USER`, `LOGNAME`, `SHELL`, and the state dir names `ALLBOX_STATE_DIR` and `XDG_STATE_HOME`, so a plug-in keeps its
ledgers and local boxes where the host does) and the names listed in config `providers.<name>.env` (e.g. a cloud CLI's config dir).
So a plug-in only ever sees its own key: never another provider's key, nor the host's config path.

Failure: exit non-zero and print `{"error": "text", "kind": "KIND"}` on stdout (or as the last stderr line).
The host scrubs the text again before showing it. A `create` that made a box but could not finish or clean it up
adds `"box_id": "ID"`: the host keeps that box in its ledger (an orphan row) and deletes it on the next reap.

Streaming: an `exec` request carries `"stream": true` when the host wants live output. The plug-in may then
print event lines `{"stream": "stdout"|"stderr", "data": "..."}` before its final response line. A plug-in
that ignores `stream` still works (output arrives at the end).

Rules for every provider:

- Stateless: every op names the box id. State a provider needs (a name map, SSH keys) lives under the
  state dir in `providers/<name>/`.
- `create` makes `/work` owned by the user `exec` runs as.
- Keep the labels it is given on the box when the provider has labels or tags (`labels = true`), so
  `list` can filter on them. Without labels, `list` returns what it can; the ledger is then the owner record.
- `destroy` of a box already gone is success.
- Declare in `network` only the modes the provider really **enforces**. Never "best effort".
- Never print the key; let errors pass through `classify()` for a kind.

### Ops

Required: `create`, `exec`, `put`, `get`, `destroy`, `list`. Optional (listed in `Capabilities.ops`):
`extend`, `snapshot`, `drop_snapshot`, `network`, `pause`, `resume`, `url`. Plus `capabilities` (no request).

| op | request | response |
|---|---|---|
| `capabilities` | none | the `Capabilities` JSON (below) |
| `create` | `{"name","cpu","mem_gib","disk_gib","network":"none\|package\|open","image","arch","life_s","labels":{},"hosts":[],"from","prebuilt"}` | `{"id","cpu","mem_gib","disk_gib"}` (size really given) plus optional `url`, `host`, `ssh` |
| `exec` | `{"id","cmd":"sh string","cwd","env":{},"timeout_s","stream"}` | `{"exit","stdout","stderr"}`; timeout = `exit` 124, not an error; each stream capped at 1 MiB, tail kept |
| `put` | `{"id","local":"/abs","remote":"/work/x","skip":[".git"]}` | `{}`; a directory's contents merge into remote, a file lands at remote, parents made |
| `get` | `{"id","remote","local":"/abs","file"}` | `{}`; same path rules as put. `"file": true`: one regular file (symlinks followed) through the provider's file API, no shell or `tar` in the box; anything else fails. A provider without a file API packs it with `tar` as a plain get |
| `destroy` | `{"id"}` | `{}` (gone = success) |
| `list` | `{"labels":{}}` (filter; `{}` = every box the key can see) | `{"boxes":[{"id","labels","created","state"}]}`, plus `"stopped"` (RFC3339) on a box the provider stopped |
| `list` (snapshots) | `{"snapshots":true,"labels":{}}` | `{"snapshots":[{"name","created","state","labels":{"install","folder","tail"}}]}`: this provider's own snapshots, filtered on the labels it keeps; a provider that cannot list them answers its boxes |
| `extend` | `{"id","life_s"}` (`0` = no end, only when `max_life_s` is null) | `{}` |
| `snapshot` (one call) | `{"id","labels","tail"}` | `{"snapshot":"ID"}` (`"ready": true` or no `ready` = saved in this call) |
| `snapshot` (start) | `{"id","start":true,"labels":{},"tail":"8 hex"}` | `{"snapshot":"ID","ready":false}` at once while the box still saves (`ready: true` when the provider saved in this call) |
| `snapshot` (wait) | `{"id","snapshot":"ID"}` | `{"snapshot":"ID","ready":true}` once the box is back and the snapshot can start boxes; an error = it never got there |
| `drop_snapshot` | `{"snapshot"}` | `{}` (already gone = success, or kind `gone`); refuses a snapshot still saving where the provider would answer ok and keep it |
| `network` | `{"id","network","hosts":[]}` | `{}` only once the provider reports the new mode in force (read back) |
| `pause` / `resume` | `{"id"}` | `{}` |
| `url` | `{"id","port"}` | `{"url"}` |

Snapshot fields: `labels` and `tail` name the snapshot where the provider keeps no labels on snapshots (`install`
and `folder` labels plus the 8 hex `tail` come back as labels in a snapshot `list`, so a save made after a failed
request is still found by its tail). `create` with `"from":"ID"` starts the box from a snapshot this provider made:
a snapshot gone or still saving fails kind `image` before any box is made, one smaller than the ask kind `size`.
`create` with `"prebuilt":"NAME"` is a hint: the provider maps NAME to its own image through `options.prebuilt`
and makes a plain box when the name is not there, or the request also has `from` or `image`; a mapped image the
provider no longer has fails kind `image`.

`hosts` adds names to the `package` allow list (validated, `*.name` allowed). Default list:
`contract.DEFAULT_PACKAGE_HOSTS`; a provider's `options.package_hosts` replaces it.

### Error kinds

| kind | meaning |
|---|---|
| `size` | asked size not available |
| `quota` | account limit (boxes at once, cores) |
| `rate` | too many calls, retry soon |
| `outage` | provider down, 5xx, a call that hung |
| `auth` | key missing or rejected |
| `credit` | balance empty |
| `image` | image, template or snapshot missing |
| `gone` | box no longer exists |
| `transfer` | put or get timed out or lost its connection |
| `unsupported` | op or option this provider does not have (a network mode it cannot enforce, an arch) |
| `bad_request` | malformed request |
| `other` | anything else |

The host adds two of its own, never sent by providers: `refused` (a guard said no, exit 2) and `cost`
(over the cost cap, exit 4).

### Capabilities

Declared once per provider (`Capabilities` in `contract.py`). Config can lower `max_*` and narrow
`network`, never raise them.

| field | type | meaning |
|---|---|---|
| `network` | list | modes the provider enforces: `none` (no egress), `package` (registries only), `open` |
| `arch` | list | `x64`, `arm64` |
| `ops` | list | ops it answers |
| `snapshots`, `pause`, `set_network` | bool | optional features |
| `gpu`, `docker`, `persistent_disk`, `public_url`, `images` | bool | box features (`images` = any OCI image) |
| `labels` | bool | the provider stores labels; `list` can filter on them |
| `native_ttl` | bool | the provider itself ends the box at `life_s` (no reaper process needed) |
| `general` | bool | false for CI runners: `route` never picks it unless allowed by name |
| `max_cpu`, `max_mem_gib`, `max_disk_gib` | number | per-box caps (0 = unknown) |
| `max_life_s` | int or null | longest life; null = no provider cap (the reaper is the only end) |
| `price` | object | list price per hour: `vcpu_hour`, `gib_hour`, `disk_gib_hour`, `flat_hour` |
| `key_env` | list | env vars that may hold the key, first set wins |
| `auth` | string | `key`, `cli` (a logged-in CLI like `az`), `none` |
| `needs` | list | `bin:NAME` and `py:MODULE` that `allbox doctor` checks |
| `extra` | string | pip extra: `pip install 'allbox[e2b]'` |

Built-in table (defaults; plan limits vary, lower them in config):

| provider | network enforced | arch | max vCPU / GiB / disk | max life | labels | notes |
|---|---|---|---|---|---|---|
| e2b | none, package, open | x64 | 8 / 8 / 20 | 24 h | yes | snapshots, pause, public URL |
| daytona | none, package, open | x64 | 32 / 32 / 0 (current platform, the default); 4 / 8 / 10 on the older platform (`options.tier_max`) | 24 h | yes | `options.platform = "v1"` or an older `api_url` picks the older platform (adds pause and snapshots); Docker, GPU, any image, set_network |
| depot | open (none, package, open with `options.lockdown`) | x64, arm64 | 64 / 256 / 500 | 24 h | yes (in the box name) | Docker (not with lockdown), snapshots, per vCPU billing; labels ride in the name `<name>--<owner>--<ref>`; lockdown enforces the mode in the box (nftables, no root for runner) and adds set_network |
| luxor | none, open (+package with allow lists) | x64 | 32 / 128 / 100 | 24 h | yes | memory pause, snapshots; no native TTL: the reaper ends boxes |
| nirvana | open | x64 | 32 / 128 / 512 | none | yes (tags) | SSH, own IP; reaper ends boxes |
| dedalus | open | x64 | 16 / 64 / 20 | none | no | persistent disk, sleep/wake |
| azure | none, open | x64, arm64 | 64 / 512 / 1024 | none | yes (tags) | `az` login; reaper ends boxes |
| blacksmith | open | x64, arm64 | 2 / 7 / 74 (runner label) | 2 h | no | CI Testbox only (`general = false`) |
| local | open (subprocess), none + open (docker) | host | host | none | yes | tests and offline use |

## Safety

### Owner id and labels

Each install has a random **owner id** (`STATE/owner-id`). Every box gets three labels:

| label | value |
|---|---|
| `allbox` | `1` |
| `allbox-owner` | the owner id |
| `allbox-ref` | a random token for this box (also in the ledger) |

Users can add their own labels (`--label k=v`); keys `allbox` and `allbox-*` are reserved and refused.

### Refusing foreign boxes

- Every command that names a box (`exec`, `put`, `get`, `rm`, `extend`, `cost <box>`) resolves it through
  the ledger: a box not created by this install (not in the ledger, or in it under another owner id) is
  refused with exit 2. A pending row (create never finished) is refused until `ls` resolves it.
- `rm`, `extend` and the reaper also check the **live** labels (`list` filtered on `allbox-ref`): a box whose
  labels no longer match is refused, never deleted. A box missing from the provider's list still gets a
  `destroy` (a list may skip stopped boxes or paginate; destroy of a gone box is success), then its row is closed.
- `rm` acts on each box in turn: one failure (refused or a provider error) is reported in `errors` and the
  rest still go (exit 1, or 2 when every failure was a refusal).
- `rm A B C` resolves every target first: one foreign target refuses the whole list before anything is touched.
- `rm --mine` deletes only live ledger rows of this owner.
- `ls --all` shows other boxes the key can see, marked `mine: false, read_only: true`. Nothing acts on them.

### TTL and the reaper

- Every create has a TTL (`--ttl MIN`, default 60). `--keep` means no end (it implies `--ttl 0`; `--keep` with a
  nonzero `--ttl` is refused, and `--ttl 0` alone needs `--keep`); it is refused on a provider with a
  `max_life_s`. A TTL over `max_life_s` is refused.
- The TTL is sent as `life_s`, so a provider with `native_ttl` ends the box itself.
- For other providers, create spawns a **detached reaper** (`python -m allbox.reaper KEY`, new session,
  so it outlives the CLI, started in the state dir so nothing in the caller's folder is imported). The key and a
  fresh **reaper token** go over its stdin, never argv, env or a file; the token is written to the row before
  the process starts. It sleeps until `expires`, then deletes the box through the same guarded path as
  `allbox reap`. It quits early when the row is deleted, the TTL is dropped, or the row's `reaper_token` is not
  its own (`extend` started a newer one). Log: `STATE/reaper.log`.
- A failed delete (provider down, rate limit, offline) is retried with backoff (1, 2, 5, 10, then every 15 min)
  until the box is gone or config `reaper_deadline_h` (default 24) past the TTL. Each failure is written to the
  row (`reap_error`, `reap_failed_at`), so `allbox ls` shows the box as `EXPIRED, DELETE FAILED` with a hint.
  A refusal is never retried.
- Backstop when the machine slept or rebooted: `allbox ls` flags expired boxes (`expired: true`, a hint line)
  and `allbox reap` deletes every own expired box (live labels checked). Never a foreign one.
- `extend BOX MIN` sets `expires = now + MIN` (cost-checked again; a provider max life counts from create).
- `ALLBOX_NO_REAPER=1` turns the detached reaper off (tests, CI).

### Cost model and cap

- `rate_usd_h = cpu x vcpu_hour + mem_gib x gib_hour + disk_gib x disk_gib_hour + flat_hour` from the
  provider's list `price`. It is an estimate, never a bill (credits, discounts and free tiers are not known).
- Create refuses (exit 4) when `rate x TTL` (a kept box: `rate x 24 h`) is over the cap. The cap is
  `--max-usd`, else `ALLBOX_MAX_USD`, else config `max_usd`, else **$5**. Raising it is always explicit: the
  error says the exact `--max-usd` that would pass.
- `extend` checks the new window the same way, and also the box's **total**: spend so far + the new window must
  stay under `max_total_usd` (config; default 4 x the cap the box was created under), so repeated extends can
  not keep a box alive forever under a per-window cap. A larger `--max-usd` on the CLI raises the total to 4 x it.
- A provider that gives a bigger box than asked has the cap checked again at the real size; over it, the box
  is deleted and the create fails with exit 4.
- `allbox cost` shows per box run hours, spend so far (rate x run time) and the projection to its TTL.
- `--dry-run` on create prints the plan, price and estimate and creates nothing.

### Network modes

`none` (no egress), `package` (package registries only, plus `--host` names), `open`. A create asking a mode
the provider does not enforce fails with kind `unsupported`. Nothing is "best effort". The default is `open`.

## Ledger

`STATE/ledger.jsonl` (mode 0600). One JSON event per line; rows are merged by `key` in file order (later
fields win), so a crash loses at most the last line and a torn line is skipped. Writers take `flock(LOCK_EX)`
and fsync; readers take `LOCK_SH`.

Row fields:

| field | meaning |
|---|---|
| `key` | `b:<16 hex>`, ours, never reused |
| `provider`, `id`, `name` | where the box is; `id` null while `pending` |
| `owner`, `ref` | owner id and the box's ref label |
| `labels` | user labels |
| `created`, `expires` | RFC 3339 UTC; `expires` null = kept |
| `cpu`, `mem_gib`, `disk_gib`, `network` | the size given and the mode |
| `rate_usd_h`, `max_usd`, `max_total_usd` | list price per hour, the per-window cap, the total cap across extends |
| `url`, `ssh`, `host` | access hints from create, with tokens stripped (query strings, URL users, token ssh users) |
| `pending` | true from before the create call until the id is written |
| `reaper_pid`, `reaper_token` | the live reaper for this row; only the reaper holding the token acts |
| `reap_error`, `reap_failed_at` | the last failed delete of an expired box (`ls` flags it) |
| `orphan` | a failed create left a box (`box_id` in the error): the row is live and expired, so reap deletes it |
| `unknown` | a pending row no list can resolve (provider without labels): kept visible, never silently closed |
| `deleted`, `note` | when and why it ended (`removed`, `TTL reached`, `gone`, `create failed: ...`) |

The row is written **before** the provider create call, so a crash mid-create leaves a pending row with the
ref. A create error closes the row only when its kind proves no box was made (`auth`, `credit`, `quota`, `size`,
`image`, `bad_request`, `unsupported`, `rate`); after `outage`, `transfer` or `other` it stays pending. `ls`/`reap`
then find the box by its `allbox-ref` label; on a provider with labels whose list shows no such box for an hour
the row is closed. On a provider without labels the row turns `unknown` after an hour, with a note naming the
console and the box name: delete it there, then `allbox rm KEY --forget` drops the row.

## Keys

- Default: the provider's `key_env` env vars (`E2B_API_KEY`, `DAYTONA_API_KEY`, `DEPOT_TOKEN`,
  `LUXOR_API_KEY`, `NIRVANA_API_KEY`, `DEDALUS_API_KEY`). `azure` and `blacksmith` use their own CLI login.
- Config `providers.<name>.key` overrides: `env:NAME`, `pass:ENTRY` (`pass show ENTRY`, first line),
  `cmd:SHELL COMMAND` (first line of stdout, e.g. a 1Password or keychain read), `file:PATH`.
- Keys are resolved only when a provider is called. `providers`/`doctor`/`route` only check that a key is
  configured (no `pass`/`cmd` run).
- Never printed: every resolved key is remembered in-process and `scrub()` replaces it with `<secret>` in every
  error, plug-in answer and reaper log line; common token shapes (Bearer headers, `api_key=...`, known key
  prefixes) are masked too. Plug-ins get the key in env `ALLBOX_SECRET` (and no other provider's key), the
  reaper over stdin. A local subprocess box gets only `PATH`, `LANG`, `LC_*`, `TERM`, `TZ`, `TMPDIR`, `SHELL`,
  `USER`, `LOGNAME` from the host env (an allow list), its own `HOME`, and what the exec request sets.

## Routing

`allbox route [--cpu N --mem GIB --disk GIB --network M --arch A --ttl MIN --gpu --docker --snapshots --pause
--persistent --image --allow NAME]` and `allbox create` without `--provider`.

A provider is **out** when: off in config; not implemented (stub); no key; not general (unless `--allow`);
cannot enforce the network mode; lacks the arch, GPU, Docker, snapshots, pause, persistent disk or image
support asked; too small; its max life is shorter than the TTL (or it has one and `--keep` was asked); or the
TTL estimate is over the cost cap. Each excluded provider is listed with its reasons.

The rest are ranked by the shared routing order (`router.ROUTE_ORDER`):

1. **e2b**: default small throwaway box (up to 8 vCPU / 8 GiB, under 24 h), pause, public URL.
2. **daytona**: Docker in Docker or compose, GPUs, any image, bench boxes.
3. **depot**: native arm64, fast Docker builds, snapshot/restore, under 24 h (this early slot only for
   arm64 or `--docker` asks).
4. **luxor**: 8 to 32 vCPU / up to 128 GiB, many boxes, memory-keeping pause.
5. Big CPU or RAM box, cheapest first: **nirvana** (up to 32 vCPU, SSH, own IP) > **azure** (up to 64 vCPU /
   512 GB, long runs over 24 h) > **depot** (most expensive per vCPU).
6. **dedalus**: persistent disk that survives sleep, no 24 h cap.
7. **blacksmith**: CI runners (Testboxes) only, never a general box.

External plug-ins rank after the built-ins, by name. `local` is only used when named or allowed.

## CLI

All commands take `--json` (before or after the command). Exit codes: 0 ok, 1 provider or other error,
2 refused by a guard, 4 over the cost cap, 64 usage error; `exec` exits with the command's own code.
In `--json` mode errors are `{"error","kind","exit"}` on stdout.

| command | does |
|---|---|
| `allbox create [-p NAME] [--cpu --mem --disk --network --arch --image --ttl --keep --max-usd --name --label K=V --host H --dry-run]` | create (routes when no `-p`) |
| `allbox exec BOX [--cwd --env K=V --timeout S] -- CMD...` | run, streaming stdout/stderr, exit with its code (`--json`: collect) |
| `allbox put BOX LOCAL REMOTE [--skip PATH]` / `allbox get BOX REMOTE LOCAL` | copy in / out |
| `allbox ls [--all] [-p NAME]` | own boxes, expired flagged; `--all` adds foreign ones read-only |
| `allbox rm BOX... \| --mine [-p NAME] [--dry-run]` | delete own boxes only; `rm KEY --forget` drops an `unknown` pending row |
| `allbox extend BOX MIN \| --keep [--max-usd]` | new TTL from now |
| `allbox cost [BOX] [--all]` | spend so far and to TTL |
| `allbox route ...` | pick a provider, with reasons for the rest |
| `allbox providers` | capabilities, key present, implemented or stub, source |
| `allbox reap [--dry-run]` | delete own expired boxes |
| `allbox doctor` | keys, CLIs and SDKs per provider, with install hints |

## Config

Optional TOML at `$ALLBOX_CONFIG` or `~/.config/allbox/config.toml`:

```toml
max_usd = 5.0
max_total_usd = 20.0               # per box across extends (default 4 x its create cap)
default_ttl_min = 60
reaper_deadline_h = 24             # the reaper retries a failed delete this long past the TTL

[mcp]
root = "~/agent-files"             # MCP put/get local paths must sit under it
allow_local = false                # let MCP create boxes on the local provider (no isolation)
allow_cap_override = false         # let MCP raise the cost cap (with max_usd_reason)
max_usd_limit = 50.0               # optional ceiling for such an override

[providers.e2b]
key = "env:E2B_API_KEY"            # env:, pass:, cmd:, file:
max = { cpu = 8, mem_gib = 8 }     # lower caps to your plan
options = { template = "base" }    # passed to the provider only

[providers.blacksmith]
off = true

[providers.myco]
plugin = "/usr/local/bin/my-provider"   # an external plug-in under any name
env = ["MYCO_CONFIG_DIR"]               # extra host env names this plug-in may see
```

State dir: `$ALLBOX_STATE_DIR`, else `$XDG_STATE_HOME/allbox`, else `~/.local/state/allbox`.

## MCP server

`allbox mcp` serves the `Client` ops as MCP tools over stdio (extra `mcp`, SDK 1.7 or later). Same guards as
the CLI, plus rules for an agent caller:

- No `keep`, no `--all` delete: `ttl_min` is required and over 0, `extend` minutes over 0.
- `put` / `get` local paths are relative to (or must resolve inside) one root folder: config `mcp.root`, default
  `$XDG_DATA_HOME/allbox/work` (else `~/.local/share/allbox/work`, made 0700). Symlinks are resolved and a path
  that leads out is refused (exit 2). `get` refuses an existing local path unless `overwrite=true`, and never
  writes through a symlink inside the target.
- `create` with `provider = "local"` (no isolation) is refused unless config `mcp.allow_local = true`.
- A cost cap above the configured one needs config `mcp.allow_cap_override = true` **and** a written
  `max_usd_reason` (stored on the row); `mcp.max_usd_limit` bounds it when set. A lower cap never needs either.

## Adding a provider

1. Fill `allbox/providers/<name>.py`: subclass `Provider` (drop `StubProvider`), keep the `CAPS` table
   true to what you enforce, implement the required ops, raise `ProviderError(msg, kind)`.
2. Or ship an executable `allbox-provider-<name>` in any language speaking the protocol above.
3. Add offline tests with a fake SDK or HTTP layer, and tick its rows in `FEATURES.json`.
