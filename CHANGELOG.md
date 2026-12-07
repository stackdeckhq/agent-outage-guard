# Changelog

## 0.1.0 (2026-12-07)

Initial release.

- Checks public status feeds after watched commands fail in Claude Code, Codex, and Antigravity.
- Matches incidents to the affected service and skips common local errors.
- Shows active scheduled maintenance separately from outages.
- Deduplicates notices per session and per Claude Code subagent when identified.
- Expires old cooldown markers and can purge its own cache and state on uninstall.
- Skips public status feeds when commands target private GitHub or package registries.
- Finds watched commands in package scripts, Makefile recipes, shell scripts, and runner wrappers.
- Checks upstream errors from known MCP servers in Claude Code and Codex.
- Includes installation diagnostics, offline notice previews, optional debug logging, and JSON status checks.
- Honors HTTPS proxy settings and accepts a custom certificate bundle.
- Can be loaded as a Claude Code plugin from a checkout.
- Installs native Windows hooks for Claude Code and Codex.
- Includes 32 providers and supports user-configured feeds.
- Covers AWS, Google Cloud, Azure, RubyGems, and known hosts called through infrastructure and download tools.
- Reads Instatus, Status.io, Better Stack, Google Cloud Service Health, AWS Health, and Azure RSS feeds.
- Runs on Python 3.9 and newer with no runtime dependencies.
- Ships inline types and checks Python code with Ruff and strict mypy.
