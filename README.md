# agent-outage-guard

[![CI](https://github.com/stackdeckhq/agent-outage-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/stackdeckhq/agent-outage-guard/actions/workflows/ci.yml)

When `git push`, `pnpm install`, `gh pr checks`, or a deploy fails during an unattended run, a coding agent can burn tokens retrying or editing healthy code while the upstream service is down. That is hardest to spot when failures are cryptic (stuck Actions queues, generic exit codes, registry errors without an HTTP 503) or happen during active maintenance.

`agent-outage-guard` is a zero-dependency Python hook and pre-flight CLI for Claude Code, OpenAI Codex, and Antigravity. It checks the provider's public status feed after watched commands or MCP tools fail, tracks repeated upstream errors locally to bridge status-page lag, and stays quiet on healthy runs.

## What the agent sees

```text
[agent-outage-guard] Degraded service reported on GitHub (impact: minor, checked: 2026-12-07T19:32:00Z).
Affected components: Git Operations
Status page: https://www.githubstatus.com

Scope: Read the command error first. The reported incident may or may not be the cause.
```

The hook runs automatically after a failure. The agent does not need to call an MCP tool. Successful commands add zero prompt tokens.

## Install

Requires Python 3.9+ and uses only the Python standard library.

```bash
uv tool install agent-outage-guard
agent-outage-guard install
```

Or use pipx.

```bash
pipx install agent-outage-guard
agent-outage-guard install
```

To run the latest unreleased code, install from Git with `uv tool install git+https://github.com/stackdeckhq/agent-outage-guard`.

Use a persistent install for hooks. A one-shot `uvx` run would point the hook into a temporary environment.

For a clone-based install, use the bundled launcher.

```bash
git clone https://github.com/stackdeckhq/agent-outage-guard.git
cd agent-outage-guard
./bin/agent-outage-guard install --dry-run
./bin/agent-outage-guard install
```

The hook points to the clone's absolute path. Keep the clone where it is, or rerun `install` from its new location to repair the path.

Use `--client` to install for one client. In a clone, use `./bin/agent-outage-guard` in place of `agent-outage-guard`.

```bash
agent-outage-guard install --client claude
agent-outage-guard install --client antigravity
agent-outage-guard install --client codex
```

The default install skips clients without a config directory. The installer resolves symlinks, creates `.bak` backups, detects concurrent edits, and leaves unrelated hooks alone. You can also install the package from a clone with `pip install .` or `uv tool install .`.

### Claude Code plugin

The plugin supports macOS and Linux. On Windows, use `agent-outage-guard install --client claude`.

To load the plugin, run this from the cloned repository. Keep Python 3.9 or newer available as `python3` on the client's `PATH`. Use either the plugin or the settings installer for Claude Code to avoid running both hooks.

```bash
claude --plugin-dir "$PWD"
```

### Windows

Use Python 3.9 or newer and install the package with `uv tool` or `pipx`. The settings installer supports native Claude Code and Codex. Claude Code registers Bash, PowerShell, and MCP hooks. Codex uses Windows PowerShell for its native hook launcher. Antigravity and the checkout plugin are supported on macOS and Linux.

```powershell
agent-outage-guard install --client claude
agent-outage-guard install --client codex
agent-outage-guard doctor
```

Claude Code and Codex use their normal user paths under `%USERPROFILE%`, with `CLAUDE_CONFIG_DIR` and `CODEX_HOME` overrides. The guard uses `%APPDATA%\agent-outage-guard\providers.json` for optional provider settings and `%LOCALAPPDATA%\agent-outage-guard\cache` for the cache and hook state. Those files inherit the permissions of your user directories.

## Check that it works

Run the status command to check GitHub. Run the second command in a GitHub-backed repository to check the components matched by `git push`. It does not push anything.

```bash
agent-outage-guard status github
agent-outage-guard check git push
```

To try the Claude Code hook, pipe in a sample failure. It prints `{}` when the provider is healthy.

```bash
agent-outage-guard hook --client claude <<'JSON'
{"hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"git push https://github.com/example/repo.git main"},"error":"Exit code 1"}
JSON
```

Both `check` and `status` exit `0` for no matching incident or for scheduled maintenance, `2` for an outage, and `1` for an error such as an unavailable feed. An outage takes priority over an unavailable feed.

Active scheduled maintenance on a matching service gets its own notice. Upcoming windows stay silent. Statuspage v2, incident.io, Status.io, Instatus, and Better Stack expose active maintenance signals. The Google Cloud and AWS feed adapters do not have a verified active maintenance signal.

## How each client works

Client hook APIs differ, so coverage is strongest on Claude Code today:

- **Claude Code (strongest coverage).** Installs a `PostToolUseFailure` hook on `Bash` and `^mcp__.*$` in `~/.claude/settings.json`. Zero overhead on passing commands, and catches cryptic/generic failures and active maintenance without needing an explicit 503 in stderr. Skips user interrupts (`is_interrupt: true`) and local errors such as merge conflicts, TypeScript errors, and auth rejections.
- **Antigravity.** Adds an `agent-outage-guard` entry to `~/.gemini/config/hooks.json`. `PostToolUse` fast-skips common local commands (`ls`, `rg`, `cat`, etc.), queues watched `run_command` calls and failed `^mcp_.*$` calls without replacing tool output. `PreInvocation` exits immediately without heavy imports when nothing is queued; otherwise it reads the step exit code and stderr from `transcript.jsonl`, queries provider status, and adds a one-time `systemMessage`.
- **OpenAI Codex.** Installs `PostToolUse` on `^Bash$` and `^mcp__.*$` in `~/.codex/hooks.json` or `$CODEX_HOME/hooks.json`. Run `/hooks` to review and trust it. Successful calls and plain-text responses without failure signals exit on a lightweight fast path before loading provider registries or TLS modules. Codex 0.174.0 omits exit codes from plain-text `tool_response`, so plain-text Codex runs only check feeds on explicit upstream 5xx or transport errors (structured responses with `exitCode` get full coverage).

Codex 0.174.0 is the client version tested here. Other client versions are untested.

Claude Code, Codex, and Antigravity all cover known MCP servers. A known server must report an upstream error before the guard checks its status feed. Rerun `install` to update matchers on an existing installation.

### Known limits

- **Claude Code background commands:** Verified on Claude Code 2.1.337: starting a Bash command with `run_in_background: true` fires `PostToolUse` immediately with empty output and a `backgroundTaskId`, and `PostToolUseFailure` does not fire when the background command later exits non-zero. Failed background commands do not trigger outage notices in Claude Code.
- **Codex background commands:** Codex documents that a later `write_stdin` poll can deliver the original Bash command's `PostToolUse` event when it finishes, but end-to-end notices for failed background commands remain unverified (headless `codex exec` 0.174.0 does not execute untrusted hooks without interactive `/hooks` trust). [Codex hook tool coverage](https://developers.openai.com/codex/hooks#tool-coverage)

## Troubleshooting

Run `doctor` to check config paths, hook registration, executables, and bundled providers. It exits `0` when all checks pass and `1` otherwise. Use `--client` to check one client and `--probe` to test a single live feed. It uses `CLAUDE_CONFIG_DIR` and `CODEX_HOME` when set.

```bash
agent-outage-guard doctor --client claude
agent-outage-guard doctor --client codex --probe github
agent-outage-guard simulate --state outage 'gh pr list'
```

`simulate` prints the notice a failed command would produce, or prints nothing if the hook would stay quiet. It defaults to a simulated outage without network access. Use `--state healthy`, `--state unavailable`, or `--live` to change the feed state. Pass `--error` to preview how the hook classifies specific failure text.

- **The hook does not fire.** Check the entry in your client config. For a clone install, check that `python3` is on the client's `PATH`. In Codex, run `/hooks` and check that the hook is trusted. Unset `AGENT_OUTAGE_GUARD_DISABLED` if you set it to `1`.
- **You moved the clone.** Run `./bin/agent-outage-guard install` from the new location. The installer updates the recorded path.
- **The command is outside the watched set.** Only the listed CLIs and their supported subcommands are watched.

The guard can find watched commands inside package scripts (`npm`, `pnpm`, `yarn`, and `bun`), simple Makefile recipes, and local `.sh` files. It reads from the command's working directory and follows one nested package script. Reads are limited to 64 KiB per file. Runner prefixes such as `pnpm exec`, `pnpm dlx`, `npx`, `bunx`, `uv run`, `uvx`, and `poetry run` are recognized. The guard never executes a command to find its provider.

## Supported providers

Built-in providers live in [`src/agent_outage_guard/providers.json`](src/agent_outage_guard/providers.json).

| Provider | Format | Commands | Status page |
| --- | --- | --- | --- |
| GitHub | `statuspage_v2` | `git` (GitHub remotes), `gh`, `docker` (`ghcr.io`) | https://www.githubstatus.com |
| GitLab | `status_io` | `git` (GitLab remotes), `glab`, `docker` (`registry.gitlab.com`) | https://status.gitlab.com |
| Bitbucket | `statuspage_v2` | `git` (Bitbucket remotes) | https://bitbucket.status.atlassian.com |
| npm | `statuspage_v2` | `npm`, `pnpm`, `yarn`, `bun`, `npx`, `pnpx`, `bunx` | https://status.npmjs.org |
| Cloudflare | `statuspage_v2` | `wrangler`, `cloudflared` | https://www.cloudflarestatus.com |
| Vercel | `statuspage_v2` | `vercel`, `vc` | https://www.vercel-status.com |
| Fly.io | `statuspage_v2` | `fly`, `flyctl` | https://status.flyio.net |
| Supabase | `statuspage_v2` | `supabase` (remote subcommands) | https://status.supabase.com |
| PyPI | `statuspage_v2` | `pip`, `pip3`, `uv`, `uvx`, `poetry`, `twine` | https://status.python.org |
| PostHog | `incident_io` | `posthog`, `posthog-cli` | https://www.posthogstatus.com |
| Stripe | `statuspage_v2` | `stripe` | https://www.stripestatus.com |
| Docker Hub | `statuspage_v2` | `docker` (`pull`, `push`, `login`, `search`, `manifest`, `buildx`) | https://www.dockerstatus.com |
| crates.io | `statuspage_v2` | `cargo` (`add`, `install`, `fetch`, `update`, `publish`, `search`, `login`) | https://status.crates.io |
| Linear | `statuspage_v2` | `linear` | https://linearstatus.com |
| Netlify | `statuspage_v2` | `netlify`, `ntl` | https://www.netlifystatus.com |
| Render | `statuspage_v2` | `render` | https://status.render.com |
| Sentry | `statuspage_v2` | `sentry-cli` | https://status.sentry.io |
| Expo | `statuspage_v2` | `eas`, `expo` | https://status.expo.dev |
| Convex | `statuspage_v2` | `convex` | https://status.convex.dev |
| PlanetScale | `statuspage_v2` | `pscale` | https://www.planetscalestatus.com |
| DigitalOcean | `statuspage_v2` | `doctl` | https://status.digitalocean.com |
| Pulumi | `statuspage_v2` | `pulumi` | https://status.pulumi.com |
| Tailscale | `statuspage_v2` | `tailscale` | https://status.tailscale.com |
| Buildkite | `statuspage_v2` | `bk` | https://www.buildkitestatus.com |
| Sanity | `statuspage_v2` | `sanity` | https://www.sanity-status.com |
| Snyk | `statuspage_v2` | `snyk` | https://status.snyk.io |
| MongoDB Atlas | `statuspage_v2` | `atlas` | https://status.mongodb.com |
| Amazon Web Services | `aws_health` | `aws` (supported services) | https://health.aws.amazon.com/health/status |
| Google Cloud | `gcp_health` | `gcloud` (supported services) | https://status.cloud.google.com |
| RubyGems | `statuspage_v2` | `bundle`, `gem` (remote subcommands) | https://status.rubygems.org |

`curl` and `wget` match explicit URLs on known provider hosts. Remote `terraform`, `kubectl`, `brew`, and `go` commands match only when the command target or an upstream failure identifies a known host. For example, `brew` can match GitHub Packages on `ghcr.io`, and `go` can match GitHub when retrieving a module from `github.com`. Bundler notices require failure evidence from a RubyGems host. Public cloud feeds reflect provider-reported service health. Coverage can vary by region and account.

AWS and Google Cloud regional incidents apply only when the command specifies a matching region. The guard reads `--region`, `--location`, or `--zone`, then the AWS or Cloud SDK region/zone environment variables (mapping GCP zones such as `us-central1-a` to their parent region). Global incidents apply across regions.

## Add a provider in one line

Supported feed formats (`"format"` defaults to `"statuspage_v2"`):

- `"statuspage_v2"`: auto-derives `<status_url>/api/v2/summary.json`
- `"incident_io"`: auto-derives `<status_url>/api/v1/summary`
- `"instatus"`: auto-derives `<status_url>/summary.json`
- `"status_io"`: derives the Status API URL from a `/pages/<page-id>` status URL. For a vanity URL, set `summary_url` directly.
- `"better_stack"`: auto-derives `<status_url>/index.json`
- `"gcp_health"`: auto-derives `<status_url>/incidents.json`
- `"aws_health"`: uses `/public/currentevents` on the AWS Health host.

You only need four fields (`id`, `name`, `status_url`, `commands`) plus optional `format`:

```json
{
  "providers": [
    {"id": "linear", "name": "Linear", "status_url": "https://linearstatus.com", "commands": ["linear"]}
  ]
}
```

- **For your own machine:** Put that JSON in `~/.config/agent-outage-guard/providers.json` (or set `AGENT_OUTAGE_GUARD_CONFIG`). Entries in `"providers"` merge on top of the built-in list by `id`. You can also add `"extend": {"github": {"mcp_servers": ["github-work"]}}` to append extra `mcp_servers`, `hosts`, `commands`, `default_components`, or `ignore_component_patterns` to an existing provider, or `"disabled": ["sentry"]` to mute built-in providers.
- **For everyone (PRs welcome):** Add an entry to [`src/agent_outage_guard/providers.json`](src/agent_outage_guard/providers.json), run the offline tests, and run `./bin/agent-outage-guard verify-providers` to confirm the live feed schema and component names.

Optional fields include `format`, `summary_url`, `hosts`, `default_components`, `host_components`, `subcommands`, `require_subcommand_match`, and `ignore_component_patterns`. Use `mcp_servers` for a list of server names associated with the provider. Server matching ignores case and treats hyphens and underscores alike.

## How it avoids false stops

- **Skips local work:** Ignores local commands (`git status`, `git commit`, `pnpm test`, `supabase start`, `vercel dev`, `wrangler dev`), self-hosted git remotes, and `npx`/`uvx` local tool failures unless stderr points at an upstream failure.
- **Respects custom hosts:** Skips public GitHub/GitLab when `gh`/`glab` targets a self-hosted host through `GH_HOST`, `GITLAB_HOST`, `--hostname`, or a host-qualified `--repo`. An error that names only a foreign host also skips the public feed. Docker Hub is skipped for explicit private registries (and known provider registries such as `ghcr.io`, `pkg.dev`, and `registry.gitlab.com` route to their provider). Public npm and PyPI are skipped when registry/index flags, environment variables (`PIP_INDEX_URL`, `UV_INDEX_URL`, `npm_config_registry`), or `.npmrc` point elsewhere. Exports in the same shell command can set the host or registry for later commands.
- **Exact component matching:** Skips Statuspage group rows (`group: true`) and regional POP noise (such as Cloudflare airport codes or AWS region lists), and matches exact component names so a Copilot or API Shield incident never blocks `git push` or `wrangler deploy`.
- **Handles compound commands carefully:** Tokenizes quotes before splitting shell chains (so `git commit -m "fix && git push"` never triggers) and requires explicit upstream error evidence on mixed chains like `pnpm install && pnpm test`.
- **Respects Statuspage lag and clusters repeated failures:** Caches healthy feeds for 45 seconds (180 seconds during active outages, 30 seconds negative cache when offline). If stderr explicitly shows a 5xx or transport error from a known provider host while the status page is verified green (never when offline or behind a broken proxy), it emits a clearly labeled unconfirmed advisory. If 3 or more upstream errors hit the same host within 10 minutes while the feed is still green, it escalates once to a correlated notice advising the agent to stop retrying until the cause is confirmed.
- **Session cooldown:** Shows each active incident at most once every 15 minutes per session, or per Claude Code subagent when Claude supplies an agent ID.
- **Fails open and stays safe:** Enforces HTTPS on feeds and same-domain redirects, omits untrusted external incident titles from privileged agent notices (preventing prompt injection), stores cache and backup files privately (`0700`/`0600`), never writes raw commands or inline tokens to disk, and exits within a strict daemon-thread deadline on slow or offline networks.

## CLI commands

```bash
# Check live health of configured providers concurrently
agent-outage-guard status
agent-outage-guard status github npm cloudflare posthog stripe
agent-outage-guard status --degraded-only
agent-outage-guard status --json --degraded-only github npm vercel

# Check what a shell command matches and inspect its live status
agent-outage-guard check gh run watch 12345
agent-outage-guard check --json gh run watch 12345

# Wrap any command (useful for background tasks, headless Codex, CI, or other agents)
agent-outage-guard run -- git push origin main

# Wait for an outage to clear before resuming an unattended workflow
agent-outage-guard wait --timeout 300 --interval 30 github
agent-outage-guard wait --timeout 300 -- git push origin main

# Flush cached feeds and session cooldowns without uninstalling hooks
agent-outage-guard cache clear

# List built-in and custom providers
agent-outage-guard providers

# Live-verify feed schemas and configured component names (concurrent)
agent-outage-guard verify-providers
```

`check --json` and `status --json` return one object with `state` and `providers` (omitting untrusted external incident titles). The overall state is `healthy`, `outage`, `maintenance`, `unavailable`, or `error` (missing command or unknown provider). Each provider entry has `id`, `state`, `status_url`, `impact`, and `components`. Active scheduled maintenance uses `maintenance` for both state and impact. A provider with no matching outage or maintenance has a null impact and an empty component list. A command with no provider matches returns `healthy` and an empty provider list. Exit codes are `0` for healthy or maintenance, `2` for outage, and `1` for unavailable or error.

## Privacy

The hook requests only the public status feeds configured for the listed providers and any providers you add. It sends a User-Agent that names the project. Your commands stay on your machine, and the hook sends no telemetry.

## Proxies and certificate bundles

HTTPS feed requests use Python's standard proxy settings. Set `HTTPS_PROXY` or `https_proxy` to route requests through your proxy. Set `NO_PROXY` or `no_proxy` to bypass it for a comma-separated list of hosts or domains. Python uses the lowercase setting when both spellings are present.

Set `SSL_CERT_FILE` to a PEM file containing the trusted certificate authorities. Use `AGENT_OUTAGE_GUARD_CA_BUNDLE` to set a bundle for the guard alone. The guard-specific setting takes precedence. Certificate and hostname checks remain enabled.

Run `agent-outage-guard doctor` to validate the selected bundle, or add `--probe github` to try the connection. With an invalid bundle, hook notices are suppressed and `AGENT_OUTAGE_GUARD_DEBUG=1` reports which setting failed.

## Uninstall and upgrade

```bash
agent-outage-guard uninstall
```

Uninstall removes the hook entries. Use `--purge` to also remove cached statuses, cooldown markers, and pending hook state. Use `--dry-run` to preview the directory.

```bash
agent-outage-guard uninstall --purge --dry-run
agent-outage-guard uninstall --purge
```

Purge accepts the default cache directory or a custom cache directory created by the guard. It refuses directories containing unexpected files or symlinks. Installer backups and your optional provider configuration are separate files.

On POSIX systems that support directory descriptors, occasional sweeps remove cooldown markers older than seven days (at most 64 entries per pass). On Windows, use `agent-outage-guard uninstall --purge` to clear cached state.

Upgrade a uv install with `uv tool upgrade agent-outage-guard`. Use `pipx upgrade agent-outage-guard` for pipx, or run `git pull` inside your clone.

## Environment variables

- `AGENT_OUTAGE_GUARD_DISABLED=1`: Temporarily disable the hook.
- `AGENT_OUTAGE_GUARD_DEBUG=1`: Write hook decisions to stderr without printing commands, errors, or environment values.
- `AGENT_OUTAGE_GUARD_CONFIG`: Custom path to user `providers.json`.
- `AGENT_OUTAGE_GUARD_CACHE_DIR`: Custom cache directory (defaults to `~/.cache/agent-outage-guard`).
- `AGENT_OUTAGE_GUARD_CACHE_TTL`: Healthy cache TTL in seconds (default `45`).
- `AGENT_OUTAGE_GUARD_TIMEOUT`: Per-request HTTP timeout in seconds (default `2.0`).

## Development

The package ships inline types. See [CONTRIBUTING.md](CONTRIBUTING.md#lint-and-type-checks) for the Ruff and strict mypy checks.

Unit tests run offline against captured and synthetic fixtures in [`tests/fixtures/`](tests/fixtures/). The public cloud and status service fixtures retain the fields needed to exercise each feed format.

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

When editing `providers.json`, also run the live contract check. It verifies the feed shape and checks configured component names when the feed lists its components.

```bash
./bin/agent-outage-guard verify-providers
```

## License

MIT. See [LICENSE](LICENSE).

### Trademarks

The MIT license covers the code in this repository, not trademarks. "StackDeck" and its logos and brand marks remain the property of TrueWear, LLC. Forks and derivative works may not use these names or marks in a way that implies endorsement or official affiliation.

The project is not affiliated with or endorsed by Anthropic, OpenAI, Google, or any listed provider. Their names are trademarks of their owners.
