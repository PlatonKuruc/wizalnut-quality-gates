# Quality Gates for Claude Code — free starter

Three hooks that stop your agent from saying "fixed" when it never ran anything, from throwing away your uncommitted work, and from printing an API key into the transcript.

These are 3 of the 16 hooks in the full **Wizalnut Quality Gates** pack (16 hooks and 6 skills, €29): https://wizalnut.com/en/packs

Measured in our own studio: the done gate stopped 114 "done" claims that had no run after the last code edit, in 83 Claude Code sessions over 30 days (24 October – 22 November 2026), counted from the Stop-hook entries in our session transcripts.

They run **at the moment of action**, deterministically, with no model in the loop. Exit code 2 blocks the action and tells the agent why.

```
> fix the failing login test
⏺ Fixed. The login test works now.

BLOCKED.
You wrote "works now" after editing auth.py, but there was NO run
after the last edit in this turn. Reading your own change is not a run.
Which output are you claiming this from?
                            Gate: stop_no_fabricated_evidence
```

That is a real block, not a mockup.

## What the three gates stop

| Gate | Files | What it stops |
|---|---|---|
| **Done gate** | `stop_no_fabricated_evidence.sh` + `posttooluse_evidence_flags.sh` (install both) | The agent ends a turn with "fixed", "works now" or "done" after a code edit it never ran. It also refuses words of approval put in your mouth ("just like you wanted"). |
| **Git discard guard** | `pretooluse_git_discard_guard.sh` | `git checkout -- <path>`, `git restore`, `git reset --hard`, `git clean -f` when they would throw away uncommitted changes. Shows what would vanish. A clean tree passes silently. |
| **Secret expansion guard** | `pretooluse_secret_expansion_guard.sh` | `echo $API_KEY`, `printenv TOKEN`, `env \| grep SECRET`, `cat <<< $KEY`, `declare -p KEY`, `python3 -c "…print(os.environ[…])"`: common ways to print a secret variable's value into the transcript. Length and prefix checks pass. See [its limits](#secret-expansion-guard-what-it-cannot-catch-reliably). |

Each gate ships with a canary test and a kill switch: `mkdir -p ~/.claude/hooks && touch ~/.claude/hooks/<NAME>_OFF`, with the name in each hook's header (for example `SECRET_EXPANSION_GUARD_OFF`). Installed as a plugin, all three switch off at once with `claude plugin disable wizalnut-quality-gates@wizalnut`.

Requirements: Claude Code 2.x, bash (macOS 3.2 is fine), python3, jq, git.

## Secret expansion guard: what it cannot catch reliably

The guard reads the command text before it runs. It reduces accidents; it is not a sandbox and does not stop someone who is trying to get around it.

- **Secrets in files.** `cat .env`, `cat ~/.aws/credentials` or a private key file are not blocked. Neither are tools that print a stored secret, such as `gh auth token`, `security find-generic-password -w`, `op read` or `docker inspect`.
- **Scripts on disk.** `python3 script.py`, `bash -x deploy.sh` or `npm run something` may print a secret; the guard does not open the files. It does see a script written and run in the same command.
- **Split over several commands.** `echo "$MY_API_KEY" > key.txt` is allowed (nothing is printed), so a later `cat key.txt` prints it. The same goes for a variable copied to a harmless name in an earlier command.
- **Names that do not look secret.** `DATABASE_URL`, `DSN`, `SESSION_COOKIE` or `key` can hold a secret, but `echo $DATABASE_URL` and `printenv DATABASE_URL` are allowed. A search of the whole environment is blocked unless the pattern is a known harmless one (`PATH`, `NODE`, `LANG`, ...) or names one variable in full (`env | grep '^MY_SETTING='`).
- **Tools that print what they are given.** Passing a secret to a tool as an argument or on stdin is allowed. If the tool echoes it (an error message such as `cat "$MY_API_KEY"`, a database query, a verbose mode the guard does not know, an API that returns the request), the guard cannot know.
- **Code inside one-liners.** Simple variables, functions, lists and dict items are followed, but this is text analysis, not an interpreter: classes, callbacks, helper libraries (`dotenv_values`, framework settings) and values that pass through several steps can be missed. Lua, R, Go, PowerShell, AppleScript and Makefiles are not analysed.
- **Launchers.** Common ones are followed (`docker exec`, `kubectl exec`, `doppler run`, `op run`, `npx`, `uv run`, `ssh`, `watch`, ...); one that is not on the list hides the command behind it.
- **Disguised commands.** Encoded text (`base64 -d | bash`) and names assembled from values the guard cannot see.
- **Very long or damaged commands.** The analysis stops after about a second, or when the command cannot be parsed; only a few simple patterns (`echo $KEY`, `printenv KEY`, ...) are checked then.
- **Pieces of a secret.** Up to 12 characters may be shown, for prefix checks. Several such commands together can reveal more.

## Install as a plugin

```bash
claude plugin marketplace add PlatonKuruc/wizalnut-quality-gates
claude plugin install wizalnut-quality-gates@wizalnut
```

Or from inside a session: `/plugin marketplace add PlatonKuruc/wizalnut-quality-gates`, then `/plugin install wizalnut-quality-gates@wizalnut`. Start a new session afterwards; hooks load at session start. `claude plugin update wizalnut-quality-gates@wizalnut` gets the next version, `claude plugin uninstall wizalnut-quality-gates@wizalnut` removes it. Your `settings.json` is not touched.

## Or install with the script

```bash
git clone https://github.com/PlatonKuruc/wizalnut-quality-gates.git
cd wizalnut-quality-gates
bash install.sh --dry-run       # shows every change first
bash install.sh                 # into ~/.claude, backs up settings.json first
QG_HOOKS_DIR=~/.claude/hooks bash ~/.claude/hooks/tests/run_tests.sh
```

Start a new Claude Code session afterwards; hooks load at session start.

Uninstall: `bash install.sh --uninstall`. A dated backup of `settings.json` is written before every change. The script needs `jq`; the plugin does not.

Pick one way, not both: the plugin and the script together register every gate twice.

## See one fire in your own terminal

A hook reads one JSON event on stdin. Exit code 2 is what tells Claude Code to stop. From the cloned folder:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"echo $DEMO_API_KEY"}}' \
  | bash hooks/pretooluse_secret_expansion_guard.sh; echo "exit $?"
```

You get `BLOCKED - this command would PRINT the value of a secret variable` and `exit 2`.

## Run the tests

```bash
bash hooks/tests/run_tests.sh
```

This tests the hooks in this checkout; set `QG_HOOKS_DIR` to test another copy. The same command runs on Linux and macOS for every pull request.

`pretooluse_secret_expansion_guard.sh` is the same file, byte for byte, in [claude-code-secret-print-guard](https://github.com/PlatonKuruc/claude-code-secret-print-guard). Change both together.

## Each gate on its own

Want just one? Each gate is also its own plugin:
[claude-code-done-gate](https://github.com/PlatonKuruc/claude-code-done-gate) ·
[claude-code-git-discard-guard](https://github.com/PlatonKuruc/claude-code-git-discard-guard) ·
[claude-code-secret-print-guard](https://github.com/PlatonKuruc/claude-code-secret-print-guard)

## Why gates and not instructions

Every one of these started as a sentence in a memory file or in `CLAUDE.md`. The agent read the sentence and did the thing anyway, because at the moment of action the sentence was not in front of it. A hook runs at that exact moment, every time.

A gate that fires wrongly is one line to bypass and one line to disable. Disable it rather than fight it — and tell us what it caught wrongly.

## Where these come from

We run a video and automation studio on Claude Code: 130+ hooks, dozens of parallel sessions a day. Each gate exists because the mistake it stops cost us real work — a script that reported "fixed ✅" without a run and stayed dead for 16 days, a `git checkout` over another session's uncommitted changes, a key echoed into a transcript that lives on disk.

These three are the starter. The full pack is 16 gates and 6 skills: premise checks before the first edit, a brief checker for subagent prompts, a HEAD check before `commit --amend` and force-push, guards on `bash -x` over scripts that read keys, shell traps (`| grep -q` under `pipefail`, GNU `timeout` on macOS), conversation gates (vague prompts, three corrections in a row, "it doesn't work" without reading the logs), and the skills we audit our own work with — colombo, pta-gate, wald-principle, inversion, senior-review, brief-loop.

→ **[wizalnut.com/en/packs](https://wizalnut.com/en/packs)** — €29. Same installer; run it on top of the script install and it keeps one registration per gate. If you installed the plugin, uninstall it first.

## License

MIT. Use them, fork them, ship them in your own setup. The full pack is a separate, paid product.

---
[Wizalnut](https://wizalnut.com) · a trade name of Epic production s.r.o.
