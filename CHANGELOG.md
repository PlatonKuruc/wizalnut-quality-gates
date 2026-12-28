# Changelog

## Unreleased

- Secret expansion guard: follows the value through the command instead of matching text patterns. It now blocks here-strings, `declare -p`, bare `env`/`printenv`/`set`, copies, `bash -c`, `set -x`, `curl -v`, and one-liners in Python, Node, Ruby, Perl, PHP, awk and jq. It no longer blocks names-only listings, single-quoted text, or a secret written to a file or piped into a tool. The README lists what it cannot catch.
- Secret expansion guard: the analysis has its own time limit with a simple fallback, and is tested with more than 1000 cut and damaged commands.
- Tests check the hooks of the checkout they are in, and run on Linux and macOS for every pull request.

## 0.1.1 — 2026-10-15

Installable as a Claude Code plugin: `claude plugin marketplace add PlatonKuruc/wizalnut-quality-gates`, then `claude plugin install wizalnut-quality-gates@wizalnut`. Adds `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` and `hooks/hooks.json`. The gates themselves are unchanged; `install.sh` works as before.

## 0.1.0 — 2026-10

First free release. Three gates from Wizalnut Quality Gates for Claude Code 0.1.0 (done gate, git discard guard, secret expansion guard), one canary test each, the same installer as the full pack.
