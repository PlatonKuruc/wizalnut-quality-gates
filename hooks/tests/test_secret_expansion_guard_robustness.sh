#!/usr/bin/env bash
# Robustness test for pretooluse_secret_expansion_guard.sh: cut and damaged commands.
#   bash test_secret_expansion_guard_robustness.sh          # tests the hook next to this folder
#   QG_HOOKS_DIR=/path/to/hooks bash test_secret_expansion_guard_robustness.sh
# 1. 1200 damaged commands go through the hook; each must end within 2 seconds with exit 0 or 2.
# 2. The analyser gets 4000 damaged commands directly and must end without needing its time limit.
# 3. An analysis that never ends must be stopped, and the simple fallback patterns must decide.
# Nothing is executed: each command is only handed to the hook as text. The random seed is fixed.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
HOOKS_DIR="${QG_HOOKS_DIR:-$(dirname "$HERE")}"
HOOK="$HOOKS_DIR/pretooluse_secret_expansion_guard.sh"
[ -f "$HOOK" ] || { echo "❌ hook not found: $HOOK"; exit 1; }
echo "TESTS - pretooluse_secret_expansion_guard.sh, damaged commands"
python3 - "$HOOK" "$HERE/test_pretooluse_secret_expansion_guard.sh" <<'PY'
import io, json, os, random, re, signal, subprocess, sys, time, types
from multiprocessing.pool import ThreadPool

hook, corpus = sys.argv[1:3]
R = random.Random(20271227)
failed = 0
def report(name, bad, total):
    global failed
    failed += len(bad)
    print("  %s %s: %d of %d as expected" % ("❌" if bad else "✅", name, total - len(bad), total))
    for why, cmd in bad[:10]: print("       %s: %r" % (why, cmd[:200]))

try: resource = __import__("resource"); resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))     # a runaway loop must not eat the machine
except (ImportError, ValueError, OSError): pass

text = io.open(corpus, encoding="utf-8").read()
commands = [l.split(" :: ", 1)[-1].replace(u"\u23ce", "\n") for block in re.findall(r"<<'CASES'\n(.*?)\nCASES\n", text, re.S) for l in block.split("\n")]
assert len(commands) > 100, "no commands were read"
PIECES = list("()[]{}<>|&;\"'`$\\#=!\n \t*?~") + ["$(", "${", "$((", "((", "[[", "]]", "<<EOF\n", "<<<", "<(", ">(", ";;", "for x in ", "for l in(", "case x in ", "if ",
         "then ", "do ", "done", "esac", "fi", "while ", "function ", "\\\n", "$'", "a=(", "echo ", "$MY_API_KEY"]
def damage(c):
    for _ in range(R.randint(1, 4)):
        i = R.randrange(len(c) + 1); j = min(len(c), i + R.randint(1, 12)); kind = R.randrange(6)
        c = (c[:i] if kind == 0 else c[i:] if kind == 1 else c[:i] + c[j:] if kind == 2 else c[:i] + R.choice(PIECES) + c[i:] if kind == 3
             else c[:i] + c[i:j] * R.randint(2, 30) + c[j:] if kind == 4 else c[:i] + R.choice(commands) + c[i:])
    return c
def sample(n):
    if n % 10 == 0: return "".join(R.choice(PIECES) for _ in range(R.randint(1, 40)))
    if n % 7 == 0: return damage("python3 - <<'EOF'\n" + "\n".join(R.choice(commands) for _ in range(60)) + "\nEOF")
    return damage(R.choice(commands))
KNOWN = ["for l in(", "for l in (a b); do echo $l; done", "for x in a & b", "case x in a", "case x in", "case x in &", "case x in a|", "a=(", "a=(b;", "[[ a", "((", "$((", "${", "$(",
         "`", "\"", "'", "$'", "<(", "cat <<EOF", "cat <<", "x() ", "function", "for", "for ((", "{", "(", "|", "&&", "echo \\", "npx env " * 200, "$(" * 3000, "(" * 20000, "a=(" * 5000]

# 1. through the hook, as Claude Code calls it
def through_hook(c):
    p = subprocess.Popen(["bash", hook], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    try: p.communicate(json.dumps({"tool_name": "Bash", "tool_input": {"command": c}}).encode(), timeout=2)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL); p.wait(); return ("longer than 2 seconds", c)
    return None if p.returncode in (0, 2) else ("exit %s" % p.returncode, c)
batch = KNOWN + [sample(n) for n in range(1200)]
pool = ThreadPool(max(2, os.cpu_count() or 2))
report("damaged commands end within 2 seconds", [r for r in pool.map(through_hook, batch, 4) if r], len(batch))
pool.close()

# 2. the analyser itself, so that the time limit cannot hide a loop that stands still
source = re.search(r"<<'PY'[^\n]*\n(.*?)\nPY\n", io.open(hook, encoding="utf-8").read(), re.S).group(1)
guard = types.ModuleType("guard"); exec(compile(source, "guard", "exec"), guard.__dict__)
bad = []; batch = KNOWN + [sample(n) for n in range(4000)]
for c in batch:
    try: guard.limited(2, guard.analyse, c)
    except guard.Timeout: bad.append(("needed the time limit", c))
    except MemoryError: bad.append(("ran out of memory", c))
    except Exception as e:
        if "no progress" in str(e): bad.append(("a parser loop stood still", c))
report("the analyser ends on its own", bad, len(batch))

# 3. the time limit
def endless(_):
    while True: pass
guard.analyse = endless
bad = []
cases = (("echo $MY_API_KEY", True), ("cat <<< $MY_API_KEY", True), ("printenv MY_API_KEY", True), 
         ("python3 -c \"import os;print(os.environ[\\\"MY_API_KEY\\\"])\"", True), ("node -p process.env.MY_API_KEY", True), ("ls; env", True), ("printenv | sort", True), ("export -p", True),
         ("env | cut -d= -f1", False), ("env FOO=1 npm test", False), ("python3 -c 'import os; print(os.getcwd())'", False),
         ("ls -la", False), ("npm test", False))
for c, blocked in cases:
    start = time.time(); hit = bool(guard.check(c))
    if hit != blocked or time.time() - start > 2: bad.append(("blocked=%s after %.1f s" % (hit, time.time() - start), c))
report("an endless analysis falls back to the simple patterns", bad, len(cases))
sys.exit(1 if failed else 0)
PY
