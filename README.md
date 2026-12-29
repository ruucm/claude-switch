<p align="center"><img src="assets/banner.png" alt="claude-switch" width="800"></p>

# claude-switch (`cs`)

**Several Claude subscriptions, one machine, one `claude` login.** `cs` shows how much of every
account's 5-hour and weekly limits is left, sorts them by the weekly reset that comes first, and swaps
the login that Claude Code (and every agent built on it) uses — by hand or automatically.

```
Claude accounts · remaining usage · soonest weekly reset first   15:13:05
current account every 1m · others every 5m
Auto-switch on — alice is first in line · when it runs low (≤1% left, or draining fast enough to hit 0 before the next check) → bob

       #  Account     Plan          Weekly left · reset              Left/Total  5-hour · reset   Fable weekly  Fetched
  ❯ ▶  1  alice       Max 20x        48%  in 5h 47m   (Fri 21:00)     48 / 100   100%  (20:15)     60%          now
       2  bob         Max 20x        83%  in 5d 20h   (Wed 11:00)     83 / 100     0%  (17:03)     90%          4s ago
       3  carol       Max 20x        97%  in 6d 3h    (Wed 18:00)     97 / 100    85%  (19:53)     95%          4s ago
       4  carol-team  Team 5x · Acme 100%  in 6d 5h    (Wed 20:00)     29 / 29    100%  (16:13)                  4s ago
          Total                                                      257 / 329
```

Why the ordering matters: whatever is left of an account's weekly limit **disappears at its weekly
reset**. If you spread work evenly, you throw quota away every week. Using the account whose reset
comes first keeps the most usable quota alive across all accounts.

<p align="center"><img src="assets/screenshot.png" alt="cs live screen" width="900"></p>

## What it does

- **[OpenClaw plugin](#openclaw-dashboard)** — keeps the limits fresh and auto-switch running in the background, and adds a
  dashboard to inspect limits, toggle auto-switch or select an account. No terminal has to stay open.
- **One table for all accounts** — 5-hour window, weekly window, per-model weekly window (e.g. Fable),
  time until each reset, extra-usage warnings, team seats, and a `Left/Total` column that puts
  Max 20x and Team/Max 5x seats on one scale so the numbers can be added up.
- **Live screen** — keeps refreshing (current account every minute, idle ones every 5 minutes), honours
  the usage API's own rate limit the way the Claude CLI does, rings a bell when the current account hits
  a limit, and moves the cursor to the next usable account. `↑↓` pick, `Enter` switch, `a` auto-switch,
  `r` refresh, `q` quit.
- **Auto-switch** (`a` or `cs auto on`) — while a screen is open or the OpenClaw plugin runs, it
  1. keeps the **first-in-line account** in use: as soon as an account that sorts above the current one
     (its weekly reset comes sooner) has quota again, it moves there; and
  2. leaves a **draining** account just before it runs dry (≤1 % left, or the recent burn rate says it
     will hit 0 before the next check) for the next account in line.

  It never moves onto an account with extra usage enabled (that one bills instead of blocking) or onto
  one with ≤5 % left. Every move is logged to `~/.claude-accounts/auto-switch.log`.
- **Safe switching** — the stored login is swapped under the same locks the Claude CLI uses, the outgoing
  login is backed up first, the token of the account in use is never refreshed (refresh tokens are
  single-use), and nothing is written when the current login cannot be identified.
- **Linux and macOS** — on Linux the login is `~/.claude/.credentials.json`; on macOS it is the keychain item
  Claude Code keeps (`Claude Code-credentials`), which `cs` reads and writes with the same `security` commands
  as the CLI. Everything else (table, live screen, auto-switch, `cs keep`) is identical on both.
- **`cs add`** replaces `/login`: it stores the current login before starting a new one, so no account
  is lost. Same email in a personal plan and a team? Add it twice and pick the organization in the
  browser — the seat is stored separately as `name-team`.
- **`cs keep`** runs the screen inside a tmux session so a closed window or a dropped SSH session does not
  stop auto-switching. With the OpenClaw plugin you do not need it.
- **Token accounts** (`cs add-token`) — a `claude setup-token` token can be used by several macOS users at once (a
  normal login cannot). It is switched, shown and auto-switched like any account, and `CS_SHARE_CMD` can hand it to
  the other users after every switch. See [Token accounts](#token-accounts-setup-tokens).
- **Codex in the same table** (optional) — when [OpenClaw](https://github.com/openclaw/openclaw) runs on the
  machine, one more row shows what is left of the ChatGPT/Codex subscription its agents use. Shown only, see
  [Codex row](#codex-row-through-openclaw).

## Install

Python 3.9+ and the [Claude Code](https://docs.anthropic.com/en/docs/claude-code) CLI (`claude`) are
the only requirements. No third-party packages.

```sh
git clone https://github.com/ruucm/claude-switch.git
mkdir -p ~/.local/bin && ln -s "$PWD/claude-switch/cs.py" ~/.local/bin/cs   # or anywhere on your PATH
cs help
```

Linux and macOS (it uses `fcntl`, `termios` and `pty`). On Windows run it inside WSL.

macOS notes: `python3` comes with the Xcode command line tools (`xcode-select --install`) or Homebrew;
`cs keep` needs tmux (`brew install tmux`); if `~/.local/bin` is not on your `PATH`, add
`export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc`. The first `cs` run reads the keychain item Claude Code
created — no extra setup, and nothing is copied out of the keychain except into `~/.claude-accounts`.

## OpenClaw dashboard

See the current Claude login, next eligible seat, local reset times, weekly, 5-hour and Fable
limits, and optional Codex usage on a single session dashboard. Expand the list to see every seat. The **optional**
Gateway plugin does the work behind it: it samples the limits and runs auto-switch in the background for as long as the
Gateway runs, so `cs` does not have to stay open in a terminal. The terminal works without OpenClaw or Node.js.

<p align="center"><img src="assets/dashboard.png" width="820" alt="OpenClaw subscription widget with synthetic accounts, auto-switch and a view-only Codex card"></p>

### Quick start

On the Gateway machine, use the **same OS user, HOME, Claude configuration and vault** as the Claude CLI.
You need a local OpenClaw Gateway with dashboard bindings and actions (2026.12.10 or later), a Control UI
administrator, and `python3` on the Gateway's PATH. Use a trusted private board. Review the code first, then:

```sh
openclaw plugins install git:github.com/ruucm/claude-switch@<reviewed-commit>
cs dashboard --session agent:main:main   # or use your own dashboard URL instead of this key
```

That is all: the plugin starts one background process (`cs worker`), stores the login you already have and keeps
sampling. It comes back with the Gateway after a restart, and is started again if it ends. Installing does **not** turn
auto-switch on; if it is already on, the plugin takes it over. `cs` itself ([Install](#install)) is needed to pin the
dashboard and to sign further accounts in (`cs add`), not to keep anything running.

To install a directory instead, run `openclaw plugins install "$PWD"` in a checkout. A live `cs` screen can stay open next
to the plugin: they share their lookups, and only one of them switches.

Open the chosen session's dashboard in Control UI. If prompted, review the two widget capabilities:
`claude-switch.snapshot` (cached status) and `claude-switch.apply` (change the shared Claude login or auto mode).
The **same name updates in place**. To target a specific existing board rather than the main session:

```sh
cs dashboard --session 'https://example.org/dashboard/main/ops-12345678' --tab ops --lang en
```

Replace the example with the clean Control UI link (no token, fragment or query), or a full session key.
The configured Gateway resolves the session, **not** the hostname in the link. For nonstandard or ambiguous
links, supply the key. Omit `--tab` for the first tab; `--after NAME` places a new widget after another widget.
Use `--lang ko` for Korean or `--lang en` for English (default: browser language, English fallback).

### What the controls do

- **Select** → confirm: recheck the seat's quota and extra billing, turn auto-switch off and switch the
  **machine's shared Claude login**, not just this conversation. In-flight requests may finish on the old
  account. Team policies can change with the login. A stale, expired, exhausted or extra-billing seat is
  blocked. If a request times out, check the current login and auto state before retrying.
- **Auto** → confirm: change the same setting as `cs auto on|off`. Enabling it can trigger an immediate
  switch. Inactive means the setting is on but neither the plugin's worker nor a live screen holds the lock. The next
  candidate is a cache-based estimate; the worker checks fresh data before switching. Fable is not a separate trigger.
- **Refresh** reads local state, not provider APIs. Visible live widgets read every 30 seconds. The background
  worker normally samples the active login each minute and other logins and Codex every five minutes.
  Check the sample times: a dash is unknown, not zero. Countdown times are relative to the displayed
  snapshot time. The earliest weekly reset applies only to the named account.
- **Weekly usage** shows estimated Claude usage and remaining capacity across accounts, with one Max 20x
  week = 100 units. A 5x week is about 28.6 units by default. Use the same `CS_WEEK_RATIO` when pinning
  and running the Gateway. Delayed samples are labeled and counted only until their known weekly
  reset. Partial totals show how many accounts were counted; missing or unweighted limits are
  excluded. Codex is separate and always **view only**.

### No plugin? Pin a read-only snapshot

```sh
cs ls
cs dashboard --session agent:main:main --snapshot
```

This embeds aliases, plan names, limits and timestamps in the board, visible to anyone who can view it.
It is **not live**, and without the plugin a terminal has to keep `cs` running (`cs keep`). Run again with
`--refresh-snapshot` to update only an existing snapshot, or without either flag after installing the plugin to upgrade
in place. Do not schedule snapshot updates on a live widget.

### A pool that belongs to another user

One pool of [token accounts](#token-accounts-setup-tokens) can serve several OS users: an administrator keeps the accounts, and
the Gateway runs as a user that only ever gets the login in use. That user cannot read the vault, and the plugin must not switch
behind the pool's back. So the pool's own `cs` keeps the dashboard's JSON in a file, and the plugin only shows it.

1. Where the pool owner's `cs` gets its settings (next to `CS_SHARE_CMD`), add a file in a folder the owner can write and the
   Gateway's user can read, then restart the running `cs` or `cs worker`:

   ```sh
   export CS_BOARD_FILE=/var/lib/cs-pool/board.json
   ```

   It holds names, plans, percentages and reset times — no token, no email — and every user of the machine can read it.
2. Tell the plugin **before** installing it:

   ```sh
   openclaw config set plugins.entries.claude-switch.config '{"board": "/var/lib/cs-pool/board.json"}' --strict-json
   ```

   It then starts no worker of its own. The dashboard is view only; if the file is not rewritten for two minutes it says so.
3. Optional, for the buttons: `"apply"`, the command that carries out a confirmed change as the pool owner. It runs without a shell
   and gets the change as JSON on stdin. The same owner needs no `sudo`; for another owner allow exactly this one command:

   ```
   # /etc/sudoers.d/cs-board
   gateway-user ALL=(pool-owner) NOPASSWD: /home/pool-owner/.local/bin/cs board apply
   ```

   ```json
   {"board": "/var/lib/cs-pool/board.json",
    "apply": ["/usr/bin/sudo", "-n", "-H", "-u", "pool-owner", "/home/pool-owner/.local/bin/cs", "board", "apply"]}
   ```

Use the same version for the pool's checkout and the plugin. Several **machines** can use the same Claude accounts at the same time
if each has its own setup-tokens or its own `cs add` logins. Never copy a vault with normal logins to another machine: the first
refresh on one side logs the other one out.

### Access and maintenance

The plugin runs trusted local code. Review it before installing. Both RPCs additionally require
`operator.admin`, including direct calls. Only grant the write capability to code you trust: confirmation is
a UI safeguard, **not** an authorization boundary. The widget does not receive login files, OAuth tokens,
full email addresses or Gateway credentials. The plugin has no browser extension, inbound listener, model
calls or shell command input. It checks the SHA-256 of `cs.py` and `dashboard/bridge.py` before it runs them. The
worker and a confirmed selection fetch usage and refresh idle logins just like the CLI. Labels are not anonymous.

The worker writes its switches and errors to the Gateway log. To resolve a missing login or stale limits, check that log,
`cs ls`, `cs auto` and the Gateway's user/environment. For missing controls check plugin activation
(`openclaw plugins inspect claude-switch --runtime --json`), admin scopes and widget grants.

The plugin runs the Python files it was installed with, so updating a separate checkout for the terminal does not affect it.
For contributors: run `python3 tools/build-plugin.py` after changing either Python file, then `openclaw plugins build`
and `openclaw plugins validate`. An administrator-reviewed single-file backend (`openclaw plugins pack --root . --out
/tmp/claude-switch.tgz --json`, requires esbuild) carries no Python files: it needs `~/.local/bin/cs` to be a symlink to the
`cs.py` of a checkout of exactly the same version.

After upgrading the plugin, run the pin command again from a checkout of the same version to update the widget HTML, then review
any new grants.
To remove it, delete the widget from the dashboard and run `openclaw plugins uninstall claude-switch`.
This ends the background worker. It does not delete CLI accounts or change the current auto-switch setting.

## Usage

```
cs                live screen (outside a terminal: prints the table once)
cs ls             print the table once
cs 2 · cs joe     switch to that account (numbers follow the table order; names are stable)
cs add [email]    log a new account in and store it
cs add-token NAME [PLAN]   store a token from `claude setup-token` (piped in, or typed at a hidden prompt; PLAN: Max 20x default · Max 5x · Team 5x · Pro)
cs share          run CS_SHARE_CMD for the login in use (token accounts only)
cs rm [n|name]    remove a stored account (alone: pick it with ↑↓; asks first, -y skips; the file moves to ~/.claude-accounts/removed/)
cs auto [on|off]  show / enable / disable auto-switch
cs keep           live screen inside tmux session "cs" (run again to re-attach)
cs worker         the live screen's work without a screen (what the OpenClaw plugin runs)
cs board snapshot|apply   the dashboard's JSON · a confirmed change from stdin (for a pool, see above)
cs help
```

First run: `cs` stores the login you already have. Then `cs add` for each additional account.
From another machine: `ssh -t host '~/.local/bin/cs'`.

### Reading the table

| Column | Meaning |
|---|---|
| `▶` | the login in use right now |
| `Weekly left · reset` | % of the weekly limit left, time until it resets, and the weekday/time |
| `Left/Total` | the weekly limit on a shared scale: one Max 20x week = 100, a 5x seat ≈ 29 (see below) |
| `5-hour · reset` | % of the 5-hour window left and when it resets |
| `<model> weekly` | a per-model weekly limit when the API reports one (e.g. Fable). On a narrow terminal the header shrinks to the model name; the column only goes when even that does not fit |
| `Fetched` | how old the row's numbers are (live screen only) |
| `→ Use first` | the top usable account — the one whose remaining weekly quota disappears first |

The usage API only returns percentages. Anthropic publishes multipliers for the 5-hour window only
(Max 20x = 4 × Max 5x). The weekly multiplier defaults to **3.5**, a community measurement
([Classmethod, 2026-08](https://dev.classmethod.jp/)) that matched `/usage` percentages against
locally logged token usage; override it with `CS_WEEK_RATIO`.

### Codex row (through OpenClaw)

```
          Total                                                      257 / 329
          codex       Pro 100        97%  in 6d 14h   (Thu 12:06)                -               -              now  via OpenClaw · me@example.com
```

[OpenClaw](https://github.com/openclaw/openclaw) can run agents on a ChatGPT/Codex subscription next to Claude. When the
`openclaw` command is on the machine and has a ChatGPT login, `cs` adds that subscription under the Claude accounts: plan,
weekly limit left and its reset, the 5-hour window on plans that have one, and purchased credits.

- **Shown only.** The row has no number, is not part of `Total` (the plans are not comparable) and never takes part in
  auto-switch. OpenClaw keeps the login in its own store, so `cs` could not move its agents by swapping `~/.codex/auth.json`.
  With several ChatGPT logins OpenClaw picks the account itself; the row is the one it uses next.
- **No extra login, no tokens.** `cs` asks the running gateway (`openclaw gateway call models.authStatus`), which reads the
  limits anyway. Only the last percentages, reset times and the account name are kept, in `~/.claude-accounts/codex.json`.
- It is asked as often as an idle account, in the background: a slow or stopped gateway holds up nothing. The row then keeps
  the last value and says how old it is.
- No OpenClaw, or no ChatGPT login in it: no row. `CS_OPENCLAW_BIN=off` hides it.

### Token accounts (setup-tokens)

```
       #  Account     Plan              Weekly left · reset          Left/Total  5-hour · reset   Fable weekly  Fetched
       2  team-bot    Max 20x · token    38%  in 2d     (Fri 20:00)   38 / 100    65%  (22:15)    -             2m ago
```

A normal login cannot be shared between macOS users: its refresh token is single-use, so the first refresh on one side
logs the other out. `claude setup-token` makes a token that can be shared — valid for a year, scope `user:inference` only,
no refresh token. `cs add-token NAME [PLAN]` stores one (`pbpaste | cs add-token team-bot`, or paste it at the hidden
prompt). It is checked with one request (a revoked or mistyped token is refused) and saved like every login, `600`.

- **Switching** writes it the same way as any login — same locks, backup first, only `claudeAiOauth` is replaced (with
  `refreshToken: null`), and `oauthAccount` is removed from `.claude.json`. Claude Code runs on it as usual; it just shows
  no email (it cannot look one up with that scope). Switching back to a normal account restores `oauthAccount`.
- **Limits** — the usage API refuses the token's scope, so `cs` sends one tiny request (one output token from the smallest
  model) and reads the limits from the answer's rate-limit headers (`anthropic-ratelimit-unified-5h-*` / `-7d-*`, also on a
  429). Each such probe spends a sliver of quota and can open the 5-hour window of an idle account, so a token account is
  probed less often: every 2 minutes while in use, every 15 minutes otherwise (`CS_TOKEN_INTERVAL` /
  `CS_TOKEN_IDLE_INTERVAL`); in between every `cs` reuses the last probe and says how old it is. A 429 without limits backs
  off like the usage API. There is no per-model weekly data (that column shows `-`).
- **Never refreshed, never sent to `/api/oauth/*`.** The login in use is the token account whose token it holds.
  A revoked or expired token shows as such and cannot be switched to; `cs add-token NAME` again replaces it.
- **Same account twice?** No email, so `cs` cannot tell which Claude account a token belongs to. When a new token's weekly
  reset equals another account's, `cs add-token` warns: probably the same account, whose quota the `Total` would count twice.
- **Auto-switch** treats token accounts like any other account (same rules, drain checks spaced by the probe interval).

**Sharing with other users — `CS_SHARE_CMD`.** Set it to a command line, and after every switch to a token account (by
hand or by auto-switch) `cs` runs it with `{"claudeAiOauth": {…}}` of the login now in use on stdin and
`CS_SHARE_ACCOUNT=<name>` in its environment. The command decides how to reach the other users (for each one: replace
`claudeAiOauth` in its own `Claude Code-credentials` item, keep the other keys, drop `oauthAccount` from its
`.claude.json`). A non-zero exit or no answer within `CS_SHARE_TIMEOUT` is shown and logged in `auto-switch.log`.
`cs share` runs it again for the token account in use. A normal login is never passed to it — switching to one prints a
warning that the other users were not moved.

```sh
export CS_SHARE_CMD="$HOME/bin/share-claude-login"   # reads the JSON from stdin
```

### Auto-switch rules

| Situation | What happens |
|---|---|
| An account above the current one in the table has > `CS_AUTO_MIN` (5 %) left in both windows | move there — its weekly quota would otherwise be lost first |
| The current account has ≤ `CS_AUTO_FLOOR` (1 %) left in either window | move to the first account in line with > 5 % left |
| The current account is draining fast enough to hit 0 before the next check | same, one check early |
| Nowhere to go | stay, ring once, move as soon as an account frees up |
| Several `cs` screens open, or a screen next to the plugin's worker | only the one holding `auto.lock` switches; another takes over when it quits. A regular lookup takes over a value another one has just fetched |

Switching is cheap: on Linux the CLI re-reads its credentials file whenever the file's mtime changes, so a
swap takes effect on the next request without restarting anything; on macOS the CLI caches keychain reads
for 30 seconds, so running sessions follow within about half a minute. A response already in flight
finishes on the account it started with.

### Configuration

| Variable | Default | |
|---|---|---|
| `CS_INTERVAL` | `60` | seconds between fetches for the current account |
| `CS_IDLE_INTERVAL` | `300` | seconds between fetches for idle accounts |
| `CS_LIMIT_BACKOFF` | `300` | first back-off after a 429/403 from the usage API (doubles, max 1 h) |
| `CS_TOKEN_INTERVAL` | `120` | seconds between probes of a token account in use |
| `CS_TOKEN_IDLE_INTERVAL` | `900` | seconds between probes of an idle token account |
| `CS_SHARE_CMD` | unset | command run after every switch to a token account, with its login on stdin (see [Token accounts](#token-accounts-setup-tokens)) |
| `CS_SHARE_TIMEOUT` | `20` | seconds `CS_SHARE_CMD` may take before it is stopped |
| `CS_AUTO_FLOOR` | `1` | % left at which a draining account is abandoned |
| `CS_AUTO_MIN` | `5` | minimum % left (both windows) for an account to be moved onto |
| `CS_AUTO_COOLDOWN` | `30` | seconds before auto-switch is evaluated again after a move |
| `CS_WEEK_RATIO` | `3.5` | one Max 20x week ÷ one Max/Team 5x week |
| `CS_BOARD_FILE` | unset | where a running `cs` keeps the dashboard's JSON for a Gateway of another user, see [above](#a-pool-that-belongs-to-another-user) |
| `CS_VAULT_DIR` | `~/.claude-accounts` | where logins, backups, settings and the log live |
| `CS_CLAUDE_BIN` | `claude` on PATH | the CLI used by `cs add` |
| `CS_OPENCLAW_BIN` | `openclaw` on PATH, else `~/.openclaw/bin/openclaw` | the command asked for the Codex row; `off` hides the row |
| `CS_OPENCLAW_WAIT` | `6` | seconds `cs ls` waits for OpenClaw before it shows the last value (the live screen asks in the background) |
| `CS_CRED_STORE` | `keychain` on macOS, `file` elsewhere | where the CLI keeps the login: `file` = `.credentials.json`, `keychain` = the macOS keychain item |
| `CS_SECURITY_BIN` | `security` | the keychain tool (tests point it at a stand-in) |
| `CLAUDE_CONFIG_DIR` | unset | honoured like the CLI honours it: moves `.credentials.json`, `.claude.json` and the locks, and suffixes the keychain service name |

Times are shown in the machine's local time zone (`TZ`).

## How it works

Verified against the Claude CLI 2.1.310 binaries (Linux x64 and macOS arm64 — the macOS build has the
keychain code, the Linux build has it compiled out):

- Every `claude` on a machine runs on one stored login; the account shown in the UI comes from
  `oauthAccount` in `~/.claude.json`. `cs` keeps a copy of each login in `~/.claude-accounts/accounts/`
  (directory `700`, files `600`) and swaps the stored login plus `oauthAccount`.
- **Linux:** the login is `~/.claude/.credentials.json`. Before each API call the CLI compares the file's
  mtime and re-reads it when it changed — that is why a swap moves running agents without a restart.
- **macOS:** the login is the login-keychain item with service `Claude Code-credentials` and account
  `$USER` (`claude-code-user` when the name has characters outside `[A-Za-z0-9._-]`); its data is the
  same JSON the file would hold. The CLI reads it with `security find-generic-password -a $USER -w -s
  "Claude Code-credentials"`, writes it with `add-generic-password -U … -X <hex>` (through `security -i`
  while the command fits its 4 KB line buffer, as arguments otherwise), and caches reads for 30 s.
  `.credentials.json` is only the fallback the CLI writes when a keychain write fails hard; when it exists
  the CLI reads the keychain first, and its change check watches that file's mtime instead of the keychain.
  `cs` therefore writes the keychain item the same way and rewrites a leftover file as well. With
  `CLAUDE_CONFIG_DIR` set, the service name gets `-<first 8 hex digits of sha256(CLAUDE_CONFIG_DIR)>`.
- Token refresh takes `~/.claude/.oauth_refresh.lock` and `~/.claude.lock`; every credential write takes
  `~/.claude/.storage-write.lock`; config saves take `~/.claude.json.lock` (proper-lockfile directory locks).
  `cs` takes the same locks in the same order and removes stale ones the same way.
- Refresh tokens rotate: a refresh token is dead after one use. `cs` therefore never refreshes the login
  in use (the CLI will), refreshes idle accounts only when their access token is about to expire, and
  writes the rotated token to the vault immediately.
- Usage comes from `GET /api/oauth/usage` (what `/usage` shows), identity from `GET /api/oauth/profile`.
  Both are rate limited; `cs` backs off like the CLI (Retry-After, else 5 min doubling up to 1 h).
- A setup-token (scope `user:inference`) gets 403 from both. Every `POST /v1/messages` answer, a 429 included, carries
  `anthropic-ratelimit-unified-{5h,7d}-{utilization,reset,status}` (utilization a fraction, reset in epoch seconds; the
  5-hour ones only while that window runs) — that is where a token account's numbers come from. A login item whose
  `claudeAiOauth` holds the token with `refreshToken: null` works with the CLI (checked with 2.1.327 and 2.1.353).
- A login token is bound to one organization. The same email can hold a personal plan and a team seat;
  the browser login asks which one. While a team seat is in use, that team's managed settings apply.

### Safety rules (enforced in code)

1. The token of the account in use is never refreshed by `cs`.
2. Nothing is refreshed or switched when the current login cannot be identified (vault token match or profile API).
3. The current login is stored on every run; the outgoing login is backed up before every switch (last 30 kept).
4. An unverified identity never overwrites a vault entry that holds a different token.
5. Same email, different organization = different account; a team login never overwrites the personal entry.
6. Auto-switch re-fetches every account right before acting and does nothing if the picture changed meanwhile
   (a token account's probe counts when it is no older than `CS_TOKEN_INTERVAL`).
7. A token account is never refreshed and never sent to `/api/oauth/*`; `CS_SHARE_CMD` only ever gets a login without a
   refresh token.

Do not use `/logout` inside `claude` — it can invalidate the stored login of that account. Use `cs add` instead of `/login`.

## Caveats

- `~/.claude-accounts` contains login tokens. Keep it on this machine; do not copy or commit it.
- On macOS the keychain item's access list trusts the `security` tool, so any process running as you can
  read the login with one command — that is how Claude Code itself works; `cs` adds no new exposure.
- Idle refresh tokens expire after roughly four weeks of disuse. Running `cs` now and then keeps them alive.
- A setup-token lasts a year from when it was made, which `cs` cannot see; it writes an expiry 360 days after
  `cs add-token`. Anyone who gets the token can use the account until it expires — hand it only to users you trust.
- Anthropic's consumer terms do not address multiple subscriptions explicitly; rotating accounts to
  work around limits is a grey area. You decide whether that is acceptable for your situation.
- This relies on undocumented CLI behaviour (file paths, lock names, endpoints). A CLI update can break it.

## Tests

Dashboard checks (isolated vault, mock Gateway and synthetic accounts):

```sh
python3 -I dashboard/test_bridge.py
node --test dashboard/test_methods.mjs
openclaw plugins validate --root .
openclaw plugins lint --root .
node tools/dashboard-demo.cjs   # optional: with Playwright + Chromium; add --capture to update the README image
```

```sh
python3 -I test_cs.py                    # ~2 minutes — the platform's login store (file on Linux, keychain on macOS)
python3 -I test_cs.py --store keychain   # the keychain path anywhere (on Linux through a stand-in for `security`)
```

45 scenarios / 325 checks against a fake `HOME` and a fake API server (token rotation, single-use refresh
tokens, User-Agent check, per-account reset times, rate limiting, team seats, setup-tokens answered on `/v1/messages`
with rate-limit headers) and stand-ins for `openclaw` and a `CS_SHARE_CMD`, plus 4 keychain scenarios in keychain mode
(342 checks in total: the keychain next to a leftover file, the file-only fallback, long
items, a locked keychain). The live screen is driven on a real pty; auto-switch scenarios ramp usage over time to exercise the
burn-rate rule; `cs keep` uses a private tmux server; `cs worker` runs on pipes, as under the plugin. Real logins are never touched: keychain runs use
`CLAUDE_CONFIG_DIR`, so they address a test-only keychain item that is deleted afterwards. CI runs the file
mode on Linux, the keychain mode on Linux through the stand-in (Python 3.9), and the keychain mode on macOS
with the real `security` tool in a throw-away keychain. `tools/demo_screenshot.py` renders
`assets/screenshot.png` from the same fake server.

## License

MIT
