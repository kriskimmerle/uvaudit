# uvaudit

**uv Project & Workspace Auditor**

Audit [uv](https://docs.astral.sh/uv/)-specific configuration in `pyproject.toml` for best practices, deprecated patterns, security risks, and common misconfigurations.

**Zero dependencies.** Python 3.9+ stdlib only.

## Why?

uv has become THE Python package manager in 2026, with a rich configuration surface under `[tool.uv]`. But no tool audits uv-specific patterns:

- **Deprecated settings** — `tool.uv.dev-dependencies` → `[dependency-groups]`
- **Workspace-root-only settings** in member projects (silently ignored by uv)
- **Stale lockfiles** — `pyproject.toml` newer than `uv.lock`
- **Insecure indexes** — HTTP package indexes vulnerable to MITM
- **Unpinned git sources** — reproducibility risks
- **Conflicting configs** — `package = false` with `[build-system]` defined
- **Inline script deps** without Python version pins

This complements [wsaudit](https://github.com/kriskimmerle/wsaudit) (general workspace health) with uv-specific checks.

## Installation

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/uvaudit/main/uvaudit.py
chmod +x uvaudit.py

# Or install from source
pip install .
```

## Usage

```bash
# Audit current directory
uvaudit

# Audit specific project
uvaudit ./myproject

# JSON output
uvaudit --json

# CI mode (exit 1 if grade below B)
uvaudit --ci --threshold B

# Only show high+ severity
uvaudit --min-severity high

# Ignore specific rules
uvaudit --ignore-rules UV16 UV18
```

## Rules

| Rule | Severity | Description |
|------|----------|-------------|
| UV00 | Critical | No pyproject.toml or parse error |
| UV01 | Medium | Deprecated `tool.uv.dev-dependencies` (use `[dependency-groups]`) |
| UV02 | High | Workspace-root-only setting in member project (silently ignored) |
| UV03 | Medium | Stale `uv.lock` (pyproject.toml is newer) |
| UV04 | Medium | Missing `requires-python` (recommended by uv) |
| UV05 | Low | Custom index without explicit/default priority flag |
| UV06 | High | HTTP (not HTTPS) package index URL |
| UV07 | Medium-High | Git source without pinned revision/tag |
| UV08 | High | Local source path doesn't exist |
| UV09 | Medium-High | Workspace member pattern matches nothing / missing pyproject.toml |
| UV10 | Low | `package = false` with `[build-system]` defined (confusing) |
| UV11 | Medium | `package = true` without `[build-system]` (uses legacy setuptools) |
| UV13 | Medium | No `uv.lock` file (dependencies not locked) |
| UV14 | Low | Inline script dependencies without `requires-python` |
| UV15 | Medium | Conflict references non-existent extra or group |
| UV16 | Low | Override dependencies in use (should be temporary) |
| UV18 | Low | No development dependency groups defined |
| UV19 | Info | Python management disabled (`managed = false`) |
| UV20 | Low | Dependency issues (unpinned, build tools in runtime deps) |

## Example Output

```
uvaudit v0.1.0 — uv Project Auditor

SUMMARY
  Findings: 4
  Grade:    C (risk score: 13)
  Breakdown: 1 high, 2 medium, 1 low

  [    HIGH] [UV06] HTTP index: internal
             Index 'internal' uses HTTP (http://pypi.internal.com/simple), vulnerable to MITM attacks
             → Use HTTPS for package indexes to prevent tampering.
  [  MEDIUM] [UV01] Deprecated tool.uv.dev-dependencies
             tool.uv.dev-dependencies is deprecated in favor of [dependency-groups].dev
             → Move dev dependencies to [dependency-groups] dev = [...].
  [  MEDIUM] [UV03] Stale uv.lock
             pyproject.toml is newer than uv.lock
             → Run `uv lock` to update the lockfile.
  [     LOW] [UV16] Override dependencies in use (1 overrides)
             tool.uv.override-dependencies are typically temporary workarounds
             → Review overrides periodically. Remove when upstream fixes are available.
```

## Requirements

- Python 3.9+
- Zero external dependencies

## License

MIT
