# Contributing to agent-outage-guard

Thanks for helping coding agents handle provider outages.

## Scope

The hook checks for provider outages after watched commands fail. Keep changes within that scope and keep the runtime on the Python standard library.

## Lint and type checks

Install the development extra with `python -m pip install '.[dev]'`, then run the same checks as CI.

```bash
ruff check
ruff format --check
mypy
```

To run these checks without installing the tools into your project environment, use the same versions through uv.

```bash
uvx ruff@0.17.6 check
uvx ruff@0.17.6 format --check
uvx mypy@1.18.2
```

## Add a provider

1. Find its public HTTPS status page and check that it uses a [supported feed format](README.md#add-a-provider-in-one-line).
2. Add its ID, name, status URL, and watched CLI commands to [providers.json](src/agent_outage_guard/providers.json). Add component names where the feed covers several services.
3. Add an offline test for command matching and status evaluation.
4. Run the unit tests and live feed check.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests
./bin/agent-outage-guard verify-providers
```
