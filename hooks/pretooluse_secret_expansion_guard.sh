#!/usr/bin/env bash
# ============================================================================
# pretooluse_secret_expansion_guard.sh  ·  PreToolUse (matcher: Bash)
# ============================================================================
# WHAT:    Blocks a command that would PRINT the value of a secret shell variable
#          to stdout or stderr (and so into the session transcript). The variable
#          is recognised by NAME: KEY|TOKEN|SECRET|PASS|AUTH|BEARER|CREDENTIAL,
#          or a lower-case name such as api_key, access_token, password.
#          The command is parsed like a shell would (quotes, pipes, redirects,
#          here-documents, $(...)), then the value is followed to where it ends:
#            - echo/printf/print, cat <<< "$VAR", unquoted here-documents
#            - printenv, env, set, export -p, declare -p, /proc/*/environ
#            - python/node/ruby/perl/php/awk/jq one-liners that read the
#              environment and print it
#            - bash -c, eval, copies (x=$VAR; echo $x), ${!name}, functions
#            - set -x and curl -v with the secret in the command
#          Lets through what prints no secret: `[ -n "$MY_API_KEY" ]`,
#          `${MY_API_KEY:+set}`, length, hash, a prefix of up to 12 characters,
#          names only (`env | cut -d= -f1`), output sent to a file or /dev/null,
#          and passing the value to a tool as an argument or on stdin.
#          Known limits: see README. Requires: bash, python3.
#
# WHY:     Field incident (08/2026): `echo ${MY_API_KEY:-MISSING}` printed a full
#          API key into the transcript. Five other secret hooks stayed silent,
#          because they scan for LITERAL key shapes (sk-..., eyJ...), not for a
#          shell variable being EXPANDED at run time.
#
# BYPASS:  SECRET_PRINT_OK anywhere in the command (deliberate, your own risk).
#
# DISABLE: touch $HOME/.claude/hooks/SECRET_EXPANSION_GUARD_OFF
#
# TEST:    tests/test_pretooluse_secret_expansion_guard.sh
# ============================================================================
set -uo pipefail
INPUT=$(cat)

[ -f "$HOME/.claude/hooks/SECRET_EXPANSION_GUARD_OFF" ] && exit 0

# Read into a variable, not $(cat <<...): bash 3.2 on macOS cannot parse quotes there.
IFS= read -r -d '' ANALYZER <<'PY' || true
import bisect, json, os, re, signal, sys

# Rendered text uses control characters instead of real values:
SEC, UNK, NAMES, PROC = "\x01", "\x02", "\x03", "\x04"  # secret value, unknown value, names of all variables, <(...) reference
MAX_PREFIX = 12                          # characters of a secret that may be shown

# ---------------------------------------------------------------- secret names
WORDS = r"KEY|TOKEN|SECRET|PASS|AUTH|BEARER|CREDENTIAL"
LOWER = re.compile(r"passw(or)?d|passphrase|credential|(api|access|private|secret|auth|client|bearer|refresh)_?(key|token|secret)"
                   r"|^((?!next_|page_|csrf_)\w+_)?(token|secret)$|(?<!n)_pass$|(db|sql|pg|postgres|redis|mongo|user|admin|root|smtp|ftp)_pwd$|(^|_)(pat|jwt)$", re.I)
NOT_SECRET = re.compile(r"AUTHOR(?!I)|KEYBOARD|KEYTOOL|KEYCHAIN|KEYMAP|KEYWORD|KEYSPACE|MONKEY|TOKENIZERS?|PASSED|PASSING|PASSENGER|COMPASS|BYPASS|XAUTHORITY"
                        r"|(CACHE|IDEMPOTENCY|PRIMARY|FOREIGN|SORT|PARTITION)_KEY|^KEY_ID$|^GOOGLE_APPLICATION_CREDENTIALS$"
                        r"|(MAX|MIN|NUM|INPUT|OUTPUT|TOTAL|USED|PROMPT|COMPLETION|THINKING)_(\w+_)?TOKENS")
NOT_SECRET_END = re.compile(r"_(FILE|PATH|DIR|SOCK|COUNT|LEN|LENGTH|URL|URI|ENDPOINT|NAME|COLUMN|ENABLED|LIMIT|TTL|TYPE)$", re.I)
HARMLESS = set("PATH NODE HOME LANG LC SHELL USER LOGNAME TERM COLORTERM EDITOR VISUAL PAGER TZ PWD OLDPWD SHLVL HOSTNAME HOST PORT DISPLAY PROXY CI ENV DEBUG LOG "
               "VERSION REGION PROFILE TMP TMPDIR TEMP XDG VIRTUAL VENV CONDA PYTHON PYTHONPATH PYENV JAVA GO GOPATH GOROOT CARGO RUSTUP RUBY GEM NVM "
               "HOMEBREW BREW LD DYLD MANPATH INFOPATH MODE BRANCH ARCH OS CUDA NVIDIA RUST LOCALE VSCODE".split())

def names_pattern(pat):
    """Does grep -o with this pattern show only the names in NAME=value lines, as in ^(A_KEY|B_TOKEN)= ?"""
    p = pat.replace("[^=]", "x").replace("\\|", "|").replace("\\(", "(").replace("\\)", ")")
    alts = [""]; depth = 0
    for ch in p:
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if ch == "|" and not depth: alts.append("")
        else: alts[-1] += ch
    return all(a.startswith("^") and not re.search(r"\.|\[\^|\\[^wbd]|=(?!\)*$)", a) for a in alts)

def secret_name(n):
    if NOT_SECRET_END.search(n): return False
    n = NOT_SECRET.sub("", n)
    return bool(re.search(WORDS, n) or LOWER.search(n))

def selects_secret(pat):
    """Could this search pattern select a secret from an environment dump?"""
    p = NOT_SECRET.sub("", pat.upper())
    for alt in re.split(r"\\?\|", p):
        a = re.sub(r"\[[^\]]*\]|[\^$.*+=()\\\"\x27 ?]", "", alt)
        if re.search(WORDS + r"|API|CRED|_PWD|JWT|URL|URI|DSN", a): return True
        if re.fullmatch(r"\^?[A-Z_]\w*=.*", alt): continue             # one variable, named in full
        if not set(re.split(r"[_ ]+", a)) & HARMLESS: return True      # may select RESEND_API_KEY and the like
    return False

# ---------------------------------------------------------------------- parser
class Node:
    def __init__(self, t, **k):
        self.t = t; self.redirs = []; self.__dict__.update(k)

RESERVED = re.compile(r"(\{|\}|\[\[|[a-z]+)(?=[\s;&|()<>]|$)")
REDIR = re.compile(r"(\d+|\{\w+\})?(<<<|<<-|<<|<>|<&|>&|>>|>\||<(?!\()|>(?!\())|(&>>|&>)")
ASSIGN = re.compile(r"([A-Za-z_]\w*)(\[[^\]]*\])?(\+?)=")
META = " \t\n;|&()<>"

class Parser:
    # Every loop below must move self.i forward or raise ValueError. As a second line of
    # defence each look at the input is counted, so a loop that stands still ends with an error.
    def __init__(self, s): self.s = s; self.i = 0; self.docs = []; self.looks = 0; self.max_looks = 1000 + 100 * len(s)
    def look(self):
        self.looks += 1
        if self.looks > self.max_looks: raise ValueError("no progress")
    def at(self, x): self.look(); return self.s.startswith(x, self.i)
    def ch(self): self.look(); return self.s[self.i] if self.i < len(self.s) else ""
    def full_word(self):
        a = self.i; w = self.word()
        if self.i == a: raise ValueError("expected a word")
        return w
    def blank(self):
        while True:
            if self.ch() and self.ch() in " \t": self.i += 1
            elif self.at("\\\n"): self.i += 2
            elif self.ch() == "#" and (self.i == 0 or self.s[self.i - 1] in META):
                while self.ch() and self.ch() != "\n": self.i += 1
            else: return
    def newline(self):
        self.i += 1
        docs, self.docs = self.docs, []
        for d in docs:
            lines = []
            while self.i < len(self.s):
                j = self.s.find("\n", self.i); j = len(self.s) if j < 0 else j
                line = self.s[self.i:j]; self.i = min(j + 1, len(self.s))
                if d["tabs"]: line = line.lstrip("\t")
                if line == d["end"]: break
                lines.append(line)
            body = "\n".join(lines) + "\n"
            d["word"] = [("lit", body)] if d["raw"] else Parser(body).dq(None)
    def seps(self):
        while True:
            self.blank()
            if self.ch() == "\n": self.newline()
            elif self.ch() == ";" and not self.at(";;"): self.i += 1
            else: return
    def reserved(self):
        m = RESERVED.match(self.s, self.i)
        return m.group(1) if m else ""
    def top(self):
        out = self.lst(())
        if self.i < len(self.s): raise ValueError("unparsed input")
        return out
    def lst(self, end):
        out = []; cond = False
        while True:
            self.seps()
            if not self.ch() or self.ch() == ")" or self.at(";;") or self.at(";&") or self.reserved() in end: return out
            start = self.i
            pipe = [self.command()]
            while True:
                self.blank()
                if self.ch() == "|" and not self.at("||"):
                    if self.at("|&"): pipe[-1].redirs.append((2, ">&", [("lit", "1")])); self.i += 1
                    self.i += 1; self.seps(); pipe.append(self.command())
                else: break
            out.append((cond, pipe, self.s[start:self.i].strip()))
            cond = False
            if self.at("&&") or self.at("||"): self.i += 2; cond = True
            elif self.ch() == "&": self.i += 1
            if self.i == start: raise ValueError("no progress")
    def need(self, w):
        if self.reserved() != w: raise ValueError("expected " + w)
        self.i += len(w)
    def command(self):
        while True:
            self.seps(); r = self.reserved()
            if self.ch() == "!" and self.s[self.i + 1:self.i + 2] in (" ", "\t"): self.i += 1
            elif r in ("then", "do", "else", "elif", "time", "coproc"):
                self.i += len(r); self.blank()
                if r == "time" and self.at("-p"): self.i += 2
            else: break
        if self.at("(("):
            depth = 0
            while self.ch():
                depth += {"(": 1, ")": -1}.get(self.ch(), 0); self.i += 1
                if not depth: break
            n = Node("simple", assigns=[], words=[])
        elif self.ch() == "(":
            self.i += 1; n = Node("group", body=self.lst(()), sub=True, cond=False); self.close()
        elif r == "{":
            self.i += 1; n = Node("group", body=self.lst(("}",)), sub=False, cond=False); self.need("}")
        elif r == "if":
            self.i += 2; n = Node("group", body=self.lst(("fi",)), sub=False, cond=True); self.need("fi")
        elif r in ("while", "until"):
            self.i += 5; n = Node("group", body=self.lst(("done",)), sub=False, cond=True); self.need("done")
        elif r in ("for", "select"):
            self.i += len(r); self.blank(); var = None; words = []
            if self.at("(("): self.i = self.s.index("))", self.i) + 2
            else:
                m = re.compile(r"\w+").match(self.s, self.i)
                if not m: raise ValueError("expected a name")
                var = m.group(0); self.i = m.end(); self.blank()
                if self.reserved() == "in":
                    self.i += 2; self.blank()
                    while self.ch() and self.ch() not in ";\n": words.append(self.full_word()); self.blank()
                else: words = [[("var", "@")]]
            n = Node("for", var=var, words=words, body=self.lst(("done",))); self.need("done")
        elif r == "case":
            self.i += 4; self.blank(); self.word(); self.seps(); self.need("in"); body = []
            while True:
                self.seps()
                while self.at(";;") or self.at(";&"): self.i += 2; self.seps()
                if self.reserved() == "esac": break
                if self.ch() == "(": self.i += 1
                while self.ch() != ")":
                    self.blank()
                    if self.ch() == "|": self.i += 1
                    elif self.ch() != ")": self.full_word()
                self.i += 1; body += self.lst(("esac",))
            self.need("esac"); n = Node("group", body=body, sub=False, cond=True)
        elif r == "[[":
            words = []; self.i += 2
            while True:
                self.blank()
                if not self.ch(): raise ValueError("unclosed [[")
                if self.at("]]"): self.i += 2; break
                if self.ch() in META: self.i += 1
                else: words.append(self.full_word())
            n = Node("simple", assigns=[], words=[[("lit", "[[")]] + words)
        elif r == "function":
            self.i += 8; self.blank(); name = re.compile(r"[\w:.-]+").match(self.s, self.i)
            if not name: raise ValueError("expected a name")
            self.i = name.end(); self.blank()
            if self.at("()"): self.i += 2
            return Node("func", name=name.group(0), body=self.command())
        else: return self.simple()
        while self.redir(n): pass
        return n
    def close(self):
        if self.ch() != ")": raise ValueError("expected )")
        self.i += 1
    def redir(self, n):
        self.blank(); m = REDIR.match(self.s, self.i)
        if not m: return False
        self.i = m.end(); op = m.group(2) or m.group(3); fd = m.group(1)
        self.blank(); a = self.i; w = self.word()
        if op in ("<<", "<<-"):
            raw = self.s[a:self.i]; d = {"end": re.sub(r"[\\\"\x27]", "", raw), "raw": bool(re.search(r"[\\\"\x27]", raw)), "tabs": op == "<<-", "word": []}
            self.docs.append(d); w = d
        n.redirs.append((int(fd) if fd and fd.isdigit() else (0 if op[0] == "<" else 1), op, w))
        return True
    def simple(self):
        n = Node("simple", assigns=[], words=[])
        while True:
            if self.redir(n): continue
            if not self.ch() or (self.ch() in META and not self.at("<(") and not self.at(">(")): break
            m = ASSIGN.match(self.s, self.i) if not n.words else None
            if m:
                self.i = m.end()
                n.assigns.append((m.group(1), bool(m.group(3) or m.group(2)), self.word(True))); continue
            a = self.i; w = self.full_word()
            n.words.append(w); self.blank()
            if len(n.words) == 1 and re.compile(r"\(\s*\)").match(self.s, self.i):
                name = self.s[a:self.i].strip(); self.i = self.s.index(")", self.i) + 1
                return Node("func", name=name, body=self.command())
        if not (n.words or n.assigns or n.redirs): raise ValueError("empty command")
        return n
    def word(self, array=False):
        """-> list of parts: lit/qlit text, var/qvar expansion, cmd/qcmd list, proc list"""
        p = []
        while self.ch():
            c = self.ch()
            if c in "<>" and self.at(c + "("):
                self.i += 2; body = self.lst(()); self.close(); p.append(("proc", (c, body)))
            elif c == "(" and (array and not p or p and p[-1][0] == "lit" and p[-1][1][-1:] in "=@?*+!"):
                eq = array or p[-1][1][-1:] == "="; self.i += 1
                while self.ch() != ")":
                    self.blank()
                    if not self.ch(): raise ValueError("unclosed (")
                    if self.ch() == "\n": self.newline()
                    elif self.ch() == "|": self.i += 1
                    elif self.ch() != ")":
                        p += self.full_word() + [("qlit", " ")]
                self.i += 1
                if eq: break
            elif c in META: break
            elif c == "\\":
                if not self.at("\\\n"): p.append(("qlit", self.s[self.i + 1:self.i + 2]))
                self.i += 2
            elif c == "\x27":
                j = self.s.index("\x27", self.i + 1); p.append(("qlit", self.s[self.i + 1:j])); self.i = j + 1
            elif c == "\"" or self.at("$\""):
                self.i += 1 if c == "\"" else 2; p.append(("qlit", "")); p += self.dq("\"")
            elif self.at("$\x27"):
                m = re.compile(r"\$\x27((?:[^\x27\\]|\\.)*)\x27", re.S).match(self.s, self.i)
                if not m: raise ValueError("unclosed quote")
                self.i = m.end(); p.append(("qlit", ansi_c(m.group(1))))
            elif c in "$`": p += self.expansion("")
            else:
                if p and p[-1][0] == "lit": p[-1] = ("lit", p[-1][1] + c)
                else: p.append(("lit", c))
                self.i += 1
        return p
    def dq(self, end):
        p = []; buf = ""
        while True:
            c = self.ch()
            if not c:
                if end: raise ValueError("unclosed quote")
                break
            if c == end: self.i += 1; break
            if c == "\\" and self.s[self.i + 1:self.i + 2] in ("$", "`", "\"", "\\", "\n"):
                n = self.s[self.i + 1]; self.i += 2
                buf += "\\\"" if n == "\"" and not end else "" if n == "\n" else n
            elif c in "$`": p.append(("qlit", buf)); buf = ""; p += self.expansion("q")
            else: buf += c; self.i += 1
        return p + [("qlit", buf)]
    def expansion(self, q):
        if self.ch() == "`":
            m = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(self.s, self.i)
            if not m: raise ValueError("unclosed backtick")
            self.i = m.end()
            return [(q + "cmd", Parser(re.sub(r"\\([$`\\])", r"\1", m.group(1))).top())]
        if self.at("$(("):
            depth = 0; self.i += 1
            while self.ch():
                depth += {"(": 1, ")": -1}.get(self.ch(), 0); self.i += 1
                if not depth: break
            return [(q + "lit", "0")]
        if self.at("$("):
            self.i += 2; body = self.lst(()); self.close(); return [(q + "cmd", body)]
        if self.at("${"):
            a = self.i + 2; self.i = a; depth = 1; dq = bool(q)
            while depth:
                c = self.ch()
                if not c: raise ValueError("unclosed ${")
                if c == "\\": self.i += 1
                elif c == "\"": dq = not dq
                elif c == "\x27" and not dq: self.i = self.s.index("\x27", self.i + 1)
                elif c == "{" and self.s[self.i - 1] == "$": depth += 1
                elif c == "}": depth -= 1
                self.i += 1
            return [(q + "var", self.s[a:self.i - 1])]
        m = re.compile(r"\$([A-Za-z_]\w*|\d|[@*#?$!-])").match(self.s, self.i)
        if m: self.i = m.end(); return [(q + "var", m.group(1))]
        self.i += 1; return [(q + "lit", "$")]

def ansi_c(s):
    def f(m):
        x = m.group(1)
        if x[0] == "x": return chr(int(x[1:], 16))
        if x[0] in "01234567": return chr(int(x, 8) & 255)
        return {"n": "\n", "t": "\t", "r": "\r", "e": "\x1b", "a": "\a"}.get(x, x)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", f, s, flags=re.S)

# --------------------------------------------- data flow: where the value goes
# A stream is (kind, text). kind: None = nothing secret, "value" = a secret,
# "lines" = NAME=value lines with a secret, "env" = a whole environment dump.
CLEAN = (None, "")
def st(text):
    if SEC not in text: return (None, text)
    named = all(re.match(r"\s*(export )?[A-Za-z_]\w*=", l) for l in text.split("\n") if SEC in l)
    return ("lines" if named else "value", text)
def cap(s, n=200000): return s if len(s) <= n else (SEC if SEC in s else "") + s[:n]      # keeps memory bounded
def join(a, b): return (a[0] or b[0], cap((a[1] or "") + (b[1] or "")))

ECHO = set("echo printf print yes expr basename dirname figlet toilet banner cowsay".split())
FILTER = set("cat tac bat batcat tee head tail less more most nl sed gsed sort uniq tr rev fold fmt pr column cut paste join comm diff "
             "base64 base32 basenc xxd od hexdump hd strings iconv expand unexpand dd pv yq shuf gzip zcat lolcat ts sponge vis fzf "
             "grep egrep fgrep rg ggrep ag ack openssl".split())
SHELLS = set("bash sh zsh dash ksh fish".split())
LANGS = {"python": "py", "pypy": "py", "node": "js", "nodejs": "js", "bun": "js", "deno": "js", "tsx": "js", "ts-node": "js", "ruby": "rb", "perl": "pl", "php": "php"}
WRAP_ARG = {"sudo": "ughpCDRT", "doas": "uC", "nice": "n", "timeout": "ks", "gtimeout": "ks", "stdbuf": "", "xargs": "IndPLsEa", "env": "uCS", "exec": "a",
            "nohup": "", "command": "", "builtin": "", "caffeinate": "tw", "setsid": "", "noglob": "", "unbuffer": "", "time": "fo", "gtime": "fo", "ionice": "cnp"}
# commands that run another command given in their arguments
LAUNCH = set("doppler op railway heroku direnv infisical dotenv dotenv-cli npx bunx npm pnpm yarn bundle uv poetry pipenv pdm hatch rye mise asdf script strace flock retry "
             "chronic busybox parallel firejail aws-vault chamber env-cmd dotenvx fly flyctl nix-shell docker podman kubectl docker-compose oc nerdctl".split())
INNER = SHELLS | set(LANGS) | set("env printenv echo printf cat jq awk gawk set export".split())
ENVIRON = re.compile(r"/proc/[^/\s]+/environ")

class Budget(Exception): pass

class Shell:
    def __init__(self):
        self.vals = {}; self.funcs = {}; self.files = {}; self.procs = []; self.linevars = set()
        self.xtrace = False; self.cond = 0; self.depth = 0; self.steps = 0; self.err = CLEAN

    # -- words
    def value(self, n):
        if n in self.vals: return self.vals[n]
        return SEC if secret_name(n) else UNK
    def expand(self, x):
        flags = re.match(r"\(([^)]*)\)", x)          # zsh ${(P)name}
        ind = bool(flags and "P" in flags.group(1))
        if flags: x = x[flags.end():]
        if len(x) > 1 and x[0] == "#": return "0"
        if len(x) > 1 and x[0] == "!": ind = True; x = x[1:]
        m = re.match(r"([A-Za-z_]\w*|\d+|[@*#?$!-])(\[[^\]]*\])?", x)
        if not m: return UNK
        op = x[m.end():]; v = self.value(m.group(1))
        if op == "%%=*" and m.group(1) in self.linevars: return NAMES     # NAME=value line, name only
        if ind:
            if op in ("*", "@") or m.group(2): return UNK
            if NAMES in v: return SEC
            names = re.findall(r"[A-Za-z_]\w*", v)
            v = "".join(self.value(n) for n in names) or UNK
        if op[:2] == ":+" or op[:1] == "+": return self.text(op.lstrip(":")[1:])
        if op[:2] in (":-", ":=") or op[:1] in ("-", "="):
            alt = self.text(op.lstrip(":")[1:])
            return alt if v == "" else v + alt if SEC in v + alt or UNK not in v else v
        if op[:2] == ":?" or op[:1] == "?":                                # the message goes to stderr
            if SEC in self.text(op.lstrip(":")[1:]): self.err = join(self.err, ("value", ""))
            return v
        if op[:1] == ":":
            m = re.match(r":\s*\(?\s*(-?\d+)\s*\)?\s*(?::\s*(\d+))?$", op)
            if m and (m.group(2) and int(m.group(2)) <= MAX_PREFIX or -MAX_PREFIX <= int(m.group(1)) < 0): return UNK
            return v
        if re.match(r"//\?/[^$`]?$", op): return UNK
        return v if SEC in v or not op else UNK
    def text(self, s):
        if len(s) > 1 and s[0] == s[-1] == "\"": s = s[1:-1]
        return self.word(Parser(s).dq(None))
    def word(self, parts):
        out = ""
        for t, x in parts:
            if t.endswith("lit"): out += x
            elif t.endswith("var"): out += self.expand(x)
            elif t.endswith("cmd"):
                o, e = self.sub(x); self.err = join(self.err, (e[0], ""))
                out += SEC if o[0] else (o[1] or UNK).rstrip("\n")
            else:
                s = CLEAN
                if x[0] == "<":
                    s, e = self.sub(x[1]); self.err = join(self.err, (e[0], ""))
                self.procs.append((x[0], x[1], s)); out += PROC + str(len(self.procs) - 1) + PROC
        return cap(out)
    def words(self, ws):
        out = []
        for w in ws:
            v = self.word(w)
            if w and all(t in ("var", "cmd") for t, _ in w): out += v.split(" ") if " " in v.strip() else [v] if v else []
            else: out.append(v)
        return [x for x in out if x is not None]

    # -- structure
    def sub(self, body, stdin=CLEAN):
        saved = dict(self.vals), dict(self.funcs), self.xtrace
        try: return self.lst(body, stdin)
        finally: self.vals, self.funcs, self.xtrace = saved
    def lst(self, body, stdin=CLEAN):
        self.depth += 1
        if self.depth > 25: raise ValueError("too deep")
        out = err = CLEAN
        for cond, pipe, src in body:
            self.cond += cond; s = stdin
            for n in pipe:
                if len(pipe) > 1:
                    saved = dict(self.vals), self.xtrace
                    s, e = self.node(n, s)
                    self.vals, self.xtrace = saved
                else: s, e = self.node(n, s)
                if e[0] or s[0]: self.src = src
                err = join(err, e)
            self.cond -= cond; out = join(out, s)
        self.depth -= 1
        return out, err
    def step(self):
        self.steps += 1
        if self.steps > 10000: raise Budget()
    def node(self, n, stdin):
        self.step()
        if n.t == "func": self.funcs[n.name] = n.body; return CLEAN, CLEAN
        self.err = CLEAN
        if n.t == "simple":
            assigns = [(a, add, self.word(w)) for a, add, w in n.assigns]; args = self.words(n.words)
        fds = {0: stdin, 1: "out", 2: "err"}
        for fd, op, w in n.redirs:
            if isinstance(w, dict): fds[fd] = st(self.word(w["word"])); continue
            v = self.word(w)
            if op == "<<<": fds[fd] = st(v + "\n")
            elif op in ("<", "<>"): fds[fd] = self.read_file(v)
            elif op == "<&": fds[fd] = fds.get(int(v), CLEAN) if v.isdigit() else CLEAN
            else:
                dup = re.match(r"(\d+)-?$", v) if op == ">&" else re.match(r"/dev/fd/(\d+)$", v)
                to = fds.get(int(dup.group(1)), "err") if dup else fds[1] if v == "/dev/stdout" else "err" if v in ("/dev/stderr", "/dev/tty") else ("file", v, op in (">>", "&>>"))
                fds[fd] = to
                if op in ("&>", "&>>") or op == ">&" and not dup: fds[1] = fds[2] = to
        early = self.err
        si = fds[0] if isinstance(fds[0], tuple) and len(fds[0]) == 2 else CLEAN
        if n.t == "simple":
            o, e = self.simple(assigns, args, si, fds)
            if not args and not assigns and n.redirs and all(x[1] == "<" for x in n.redirs): o = si        # $(<file)
        else:
            self.cond += n.t == "for" or n.cond
            if n.t == "for":
                if n.var:
                    v = " ".join(self.words(n.words)); self.vals[n.var] = v or UNK; early = self.err
                o, e = self.lst(n.body, si)
            else: o, e = (self.sub if n.sub else self.lst)(n.body, si)
            self.cond -= n.t == "for" or n.cond
        out, err = CLEAN, (early[0], "")
        for s, to in ((o, fds[1]), (e, fds[2])):
            if to == "out": out = join(out, s)
            elif to == "err": err = join(err, s)
            elif isinstance(to, tuple) and to[0] == "file":
                p = re.match(PROC + r"(\d+)" + PROC, to[1])
                if p:
                    o2, e2 = self.sub(self.procs[int(p.group(1))][1], s); out = join(out, o2); err = join(err, e2)
                else:
                    k = os.path.normpath(to[1]); self.files[k] = join(self.files.get(k, CLEAN), s) if to[2] else s
        return out, err
    def read_file(self, name):
        p = re.match(PROC + r"(\d+)" + PROC, name)
        if p: return self.procs[int(p.group(1))][2]
        if ENVIRON.search(name): return ("env", None)
        return self.files.get(os.path.normpath(name), CLEAN)
    def assign(self, name, v, add=False):
        if secret_name(name) and (UNK in v): v = SEC
        if add or self.cond:
            old = self.value(name); v = v if old == UNK and name not in self.vals and not self.cond else old + " " + v
        self.vals[name] = cap(v, 5000)
    def simple(self, assigns, args, si, fds):
        trace = CLEAN
        if self.xtrace and (any(SEC in x for x in args) or any(SEC in v or UNK in v and secret_name(a) for a, _, v in assigns)): trace = ("value", "")
        if not args:
            for a, add, v in assigns: self.assign(a, v, add)
            return CLEAN, trace
        saved = dict(self.vals)
        cond, self.cond = self.cond, 0
        for a, add, v in assigns: self.assign(a, v, add)
        self.cond = cond
        o, e = self.run(args, si)
        if assigns:
            for a, _, _ in assigns:
                self.vals.pop(a, None)
                if a in saved: self.vals[a] = saved[a]
        return o, join(e, trace)
    def source(self, code, si=CLEAN, sub=True):
        depth, cond = self.depth, self.cond
        try: return (self.sub if sub else self.lst)(Parser(code).top(), si)
        except (ValueError, IndexError, AttributeError):             # built from values unknown here, not parseable
            self.depth, self.cond = depth, cond
            return ("value" if fallback(code) else None, None), CLEAN

    # -- commands
    def run(self, args, si):
        self.step()
        args = [a for a in args]
        while True:
            if not args: return CLEAN, CLEAN
            if SEC in args[0]: return CLEAN, ("value", "")          # "<value>: command not found"
            c = os.path.basename(args[0])
            if c not in WRAP_ARG: break
            if c == "command" and args[1:2] and args[1] in ("-v", "-V"): return CLEAN, CLEAN
            i = 1; has_arg = WRAP_ARG[c]; slot = "{}"
            while i < len(args) and args[i].startswith("-") and args[i] != "-":
                a = args[i]; i += 1
                if a == "--": break
                if c == "xargs" and a[:2] == "-I" and a[2:]: slot = a[2:]
                if c == "env" and a in ("-S", "--split-string") and i < len(args): args[i:i + 1] = args[i].split(); break
                if not a.startswith("--") and a[-1] in has_arg and len(a) == 2:
                    if a == "-I" and i < len(args): slot = args[i]
                    if c == "xargs" and a == "-a" and i < len(args): si = self.read_file(args[i])
                    i += 1
            if c in ("env", "sudo", "doas"):
                while i < len(args) and re.match(r"[A-Za-z_]\w*=", args[i]): k, v = args[i].split("=", 1); self.vals[k] = v; i += 1
            if c in ("timeout", "gtimeout"): i += 1
            if c == "env" and i >= len(args): return ("env", None), CLEAN
            if c == "xargs":
                rest = args[i:] or ["echo"]
                if si[0]: rest = [r.replace(slot, SEC) for r in rest] + [SEC]
                else: rest = rest + ((si[1] or "").split() or [UNK])
                args = rest; si = CLEAN; continue
            args = args[i:]
        rest = args[1:]; tainted = any(SEC in a for a in rest)
        opts = [a for a in rest if a.startswith("-") and len(a) > 1]; plain = [a for a in rest if a not in opts]
        val = ("value", None)
        if "/" in args[0] and self.files.get(os.path.normpath(args[0]), CLEAN)[1]:      # a script written earlier in this command
            f = self.files[os.path.normpath(args[0])][1]; m = re.match(r"#!.*?(\w+)[\d.]*\s*\n", f)
            return self.lang(LANGS[m.group(1)], [args[0]] + rest, CLEAN) if m and m.group(1) in LANGS else self.source(f)
        if c in self.funcs:
            saved = dict(self.vals)
            for i, a in enumerate(rest): self.vals[str(i + 1)] = a
            self.vals["@"] = self.vals["*"] = " ".join(rest)
            r = self.node(self.funcs[c], si)
            for k in list(self.vals):
                if not re.match(r"[A-Za-z_]", k): self.vals.pop(k)
            self.vals.update((k, v) for k, v in saved.items() if not re.match(r"[A-Za-z_]", k))
            return r
        if c in ECHO:
            if c == "printf" and rest[:1] == ["-v"] and len(rest) > 1: self.assign(rest[1], " ".join(rest[2:])); return CLEAN, CLEAN
            if c == "print" and any(re.match(r"-\w*v$", o) for o in opts): return CLEAN, CLEAN
            if c == "printf" and rest: rest = short_formats(rest)
            text = " ".join(rest[1:] if rest[:1] and rest[0] in ("-n", "-e", "-ne", "-en", "-r", "-E") else rest)
            if c == "printf" and rest: text = rest[0] + "\n" + "\n".join(rest[1:]) if "%" in rest[0] else rest[0]
            if c == "printf" and rest and re.fullmatch(r"%s(\\n)?", rest[0]): text = "\n".join(rest[1:])
            return st(text + "\n"), CLEAN
        if c == "printenv":
            if not plain: return ("env", None), CLEAN
            v = "".join(SEC if NAMES in n else self.value(n) for n in plain); return ("value" if SEC in v else None, None), CLEAN
        if c in ("export", "declare", "typeset", "readonly", "local"):
            shown = [a for a in plain if "=" not in a]
            if any(re.match(r"-\w*[fF]", o) for o in opts): return CLEAN, CLEAN
            if not plain: return ("env", None), CLEAN
            if any("p" in o for o in opts) and c not in ("export", "readonly"):
                return ("lines" if any(SEC in self.value(n) for n in shown) else None, None), CLEAN
            for a in plain:
                if "=" in a:
                    k, v = a.split("=", 1)
                    if any(re.match(r"-\w*n", o) for o in opts): v = self.value(v)            # declare -n: a reference
                    self.assign(k.rstrip("+"), v)
            return CLEAN, CLEAN
        if c == "set":
            if not rest: return ("env", None), CLEAN
            for i, a in enumerate(rest):
                if a == "--":
                    for j, v in enumerate(rest[i + 1:]): self.vals[str(j + 1)] = v
                    self.vals["@"] = self.vals["*"] = " ".join(rest[i + 1:]); break
                if re.match(r"-\w*x", a) or a == "xtrace" and rest[i - 1].startswith("-"): self.xtrace = True
                if re.match(r"\+\w*x", a) or a == "xtrace" and rest[i - 1].startswith("+"): self.xtrace = False
            return CLEAN, CLEAN
        if c == "unset":
            for a in plain: self.vals[a] = ""
            return CLEAN, CLEAN
        if c in ("read", "mapfile", "readarray"):
            names = []; i = 0
            while i < len(rest):
                if re.match(r"-\w*[pdntuNi]$" if c == "read" else r"-\w*[dnOsuCc]$", rest[i]): i += 2
                else:
                    if not rest[i].startswith("-"): names.append(rest[i])
                    i += 1
            for j, n in enumerate(names or ["REPLY"]):
                self.vals.pop(n, None); self.linevars.discard(n)
                if si[0] in ("env", "lines") and len(names) < 2: self.linevars.add(n)
                if si[0]: self.vals[n] = SEC if si[0] == "value" or "=" not in self.vals.get("IFS", "") or j == len(names or [1]) - 1 else UNK
                elif si[1] and SEC not in si[1]: self.vals[n] = si[1].strip()
                elif n.islower(): self.vals[n] = UNK
            return CLEAN, CLEAN
        if c in ("eval", "source", "."):
            if c == "eval": return self.source(" ".join(rest), si, False)
            f = self.read_file(rest[0]) if rest else CLEAN
            return self.source(f[1], si, False) if f[1] and not f[0] else (CLEAN, CLEAN)
        if c == "compgen": return (None, NAMES if any(o in ("-e", "-v", "-A") for o in opts) else None), CLEAN
        if c == "trap" and len(rest) > 1: return self.source(rest[0])
        if c == "alias":
            for a in plain:
                if "=" in a:
                    try: self.funcs[a.split("=")[0]] = Node("group", body=Parser(a.split("=", 1)[1]).top(), sub=False, cond=False)
                    except (ValueError, IndexError, AttributeError): pass
            return CLEAN, CLEAN
        if c == "watch":
            i = 0
            while i < len(rest) and rest[i].startswith("-"): i += 2 if rest[i] in ("-n", "--interval") else 1
            return self.source(" ".join(rest[i:]))
        if c in ("cp", "mv") and len(plain) == 2:
            self.files[os.path.normpath(plain[1])] = self.read_file(plain[0]); return CLEAN, CLEAN
        if c in SHELLS: return self.shell(rest, si)
        if c in ("ssh", "su", "rails"): return self.remote(c, rest, si)
        if c == "find":
            for i, a in enumerate(rest):
                if a in ("-exec", "-execdir", "-ok"): return self.run([x for x in rest[i + 1:] if x not in (";", "+")], CLEAN)
            return CLEAN, CLEAN
        if c == "ps":
            dump = rest[:1] and re.fullmatch(r"[a-zA-Z]*e[a-zA-Z]*", rest[0]) or any(re.fullmatch(r"-\w*E\w*", o) for o in opts)
            return (("env", None) if dump else CLEAN), CLEAN
        if c == "launchctl" and rest[:1] == ["getenv"] and any(secret_name(n) for n in rest[1:]): return val, CLEAN
        if c in ("tmux", "systemctl") and rest[:1] and rest[0] in ("show-environment", "showenv"):
            names = plain[1:]; return (CLEAN if names and not any(secret_name(n) for n in names) else ("env", None)), CLEAN
        if c == "envsubst":
            if si[0]: return val, CLEAN
            names = re.findall(r"\$\{?([A-Za-z_]\w*)", " ".join([si[1] or ""] + rest))
            return (val if any(SEC in self.value(n) for n in names) else CLEAN), CLEAN
        if c == "curl": return CLEAN, self.curl(rest)
        if c == "wget" and tainted and ("--debug" in opts or any(re.match(r"-[a-zA-Z]*d", o) for o in opts)): return CLEAN, ("value", "")
        if c in ("http", "https", "xh") and tainted and ("--verbose" in opts or any(re.match(r"-[a-z]*v", o) for o in opts)): return val, CLEAN
        if c == "yq" and any(secret_name(n) for n in re.findall(r"env\((\w+)\)", " ".join(rest))): return val, CLEAN
        if re.fullmatch(r"[gmn]?awk", c): return self.awk(rest, si), CLEAN
        if c in ("jq", "gojq"): return self.jq(rest, si), CLEAN
        base = re.sub(r"[\d.]+$", "", c)
        if c in LAUNCH: return self.launch(c, rest, si)
        if base in LANGS: return self.lang(LANGS[base], rest, si)
        for a in plain:                                              # files and <(...) given as arguments
            if c in FILTER: si = join(si, self.read_file(a)) if self.read_file(a) != CLEAN else si
        if c in FILTER:
            o = self.filter(c, rest, opts, plain, si)
            if c == "tee":
                if any(a in ("/dev/stderr", "/dev/tty") for a in plain): return o, si
                for a in plain:
                    if a not in ("/dev/stderr", "/dev/tty", "/dev/stdout"): self.files[os.path.normpath(a)] = si
            return o, CLEAN
        return CLEAN, CLEAN                                          # an unknown tool uses the value, it does not print it

    def shell(self, rest, si):
        i = 0; trace = False; code = None
        while i < len(rest) and re.match(r"[-+]", rest[i]):
            a = rest[i]; i += 1
            if a in ("-o", "+o", "-O", "--rcfile", "--init-file"): trace |= rest[i:i + 1] == ["xtrace"]; i += 1; continue
            if not a.startswith("--"):
                trace |= a[0] == "-" and "x" in a
                if "c" in a: code = rest[i] if i < len(rest) else ""; break
        saved = self.xtrace, dict(self.vals); self.xtrace = trace
        try:
            if code is not None:
                for j, v in enumerate(rest[i + 1:]): self.vals[str(j)] = v
                if rest[i + 2:]: self.vals["@"] = self.vals["*"] = " ".join(rest[i + 2:])
                return self.source(code, si)
            f = self.read_file(rest[i]) if i < len(rest) and rest[i] != "-" else si if i >= len(rest) or rest[i] == "-" else CLEAN
            return self.source(f[1]) if f[1] else (CLEAN, CLEAN)
        finally: self.xtrace, self.vals = saved
    def remote(self, c, rest, si):
        if c == "ssh":
            i = 0
            while i < len(rest) and rest[i].startswith("-"): i += 2 if rest[i][-1] in "bcDEeFIiJLlmOopQRSWw" and len(rest[i]) == 2 else 1
            code = " ".join(rest[i + 1:]) or si[1]; return self.source(code, si) if code else (CLEAN, CLEAN)
        if c == "su":
            return self.source(rest[rest.index("-c") + 1]) if "-c" in rest[:-1] else (CLEAN, CLEAN)
        if c == "rails": return self.lang("rb", ["-e"] + rest[1:], si) if rest[:1] in (["runner"], ["r"]) else (CLEAN, CLEAN)
        return CLEAN, CLEAN
    def launch(self, c, rest, si):
        out = err = CLEAN; start = 0
        if c in ("docker", "podman", "kubectl", "docker-compose", "oc", "nerdctl"):
            start = next((i + 1 for i, a in enumerate(rest[:8]) if a in ("exec", "run")), len(rest))
        if c in ("npm", "pnpm", "yarn") and rest[:1] and rest[0] not in ("exec", "x", "dlx"): return CLEAN, CLEAN
        rest = [x for a in rest for x in (a.split("=", 1) if re.match(r"--(command|call|run)=", a) else [a])]
        for i in range(start, len(rest)):
            a = rest[i]; name = os.path.basename(a); prev = rest[i - 1] if i else ""
            if prev in ("-c", "-C", "--call", "--command", "--run") and c not in ("docker", "podman", "kubectl", "docker-compose", "oc", "nerdctl", "uv", "strace"): o, e = self.source(a, si)
            elif prev in ("--name", "-e", "--env", "--entrypoint", "-n", "-u", "-w", "-p", "-c", "--with", "--env-file") and not (c == "op" or a in ("env", "printenv") and prev == "-e"): continue
            elif (name in INNER or re.sub(r"[\d.]+$", "", name) in LANGS) and ("/" not in a or name not in ("env", "cat", "echo")): o, e = self.run(rest[i:], si)
            else: continue
            out = join(out, (o[0], "")); err = join(err, (e[0], ""))
        return (out[0], None), err
    def curl(self, rest):
        loud = trace = False; shown = data = False; i = 0
        while i < len(rest):
            a = rest[i]; i += 1
            if a in ("--verbose",) or re.match(r"-[sSLkfgiIjlnNOpqR46#]*v", a): loud = True
            if a.startswith("--trace"): trace = trace or (rest[i:i + 1] or [""])[0] in ("-", "/dev/stdout", "/dev/stderr")
            if re.match(r"(-d|-F|--data(-\w+)?|--form(-\w+)?|--json)$", a) and i < len(rest): data |= SEC in rest[i]; i += 1
            else: shown |= SEC in a
        return ("value", "") if loud and shown or trace and (shown or data) else CLEAN

    # -- filters: what is left of the secret after a pipe
    def filter(self, c, rest, opts, plain, si):
        kind = si[0]
        if not kind: return si if c in ("cat", "tee") else (None, NAMES if NAMES in (si[1] or "") else None)
        same = (kind, None); lines = kind in ("env", "lines"); line = " ".join(rest); only_names = (None, NAMES)
        if c == "cut":
            m = re.search(r"(?:^| )(?:-[cb]|--characters=|--bytes=) ?(\d*)(-?)(\d*)$", line) or re.search(r"(?:^| )-[cb] ?(\d*)(-?)(\d*)(?= )", line)
            if m and (not m.group(2) or m.group(3) and int(m.group(3)) - int(m.group(1) or 1) < MAX_PREFIX): return CLEAN
            if lines and re.search(r"(-d ?|--delimiter[= ])=", line) and re.search(r"(-f ?|--fields[= ])1( |$)", line): return only_names
        elif c in ("head", "tail"):
            m = re.search(r"(?:-c ?|--bytes[= ])(\d+)( |$)", line)
            if m and int(m.group(1)) <= MAX_PREFIX or re.search(r"-n ?0( |$)", line): return CLEAN
        elif c in ("sed", "gsed"):
            script = " ".join(plain) or line
            if re.search(r"s(.)\.\1[^&\\]?\1(\d|1[0-3])?g", script): return CLEAN
            if lines and re.search(r"s([/|,#])=\.\*\$?\1[^&\\]*?\1", script): return only_names
            if lines and re.search(r"s([/|,#])\^?\\?\(\[\^=\][*+]\\?\)=\.\*\$?\1[^&\\]*\\1[^&\\]*\1", script): return only_names
            m = re.fullmatch(r"s([/|,#])\^?\\?\((\.+|\.\\?\{(\d+)\\?\})\\?\)\.\*\$?\1\\1[^&\\]*\1", script)       # s/(.{4}).*/\1.../
            if m and int(m.group(3) or len(m.group(2))) <= MAX_PREFIX: return CLEAN
            pats = re.findall(r"/((?:[^/\\]|\\.)+)/", script)
            if kind == "env" and any(re.match(r"-\w*n", o) for o in opts) and pats and not any(selects_secret(p) for p in pats): return CLEAN
        elif c == "tr":
            if re.search(r"(\[:print:\]|\[:graph:\]|!-~|\[:alnum:\]) .$", line) and "-d" not in line: return CLEAN
        elif c == "openssl":
            if not re.match(r"(enc|base64|aes|des)", line): return CLEAN
        elif c in ("grep", "egrep", "fgrep", "rg", "ggrep", "ag", "ack"):
            if any(o in ("--quiet", "--silent", "--count", "--files-with-matches") or re.match(r"-[a-zA-Z]*[qclL]", o) for o in opts if o[:2] != "-e"): return CLEAN
            pats = [a for i, a in enumerate(rest) if i and rest[i - 1] in ("-e", "--regexp") or re.match(r"-\w*[eE]$", rest[i - 1] if i else "") and not a.startswith("-")] or plain[:1]
            pat = "|".join(pats)
            if any(o == "--invert-match" or re.match(r"-[a-zA-Z]*v", o) for o in opts):
                return CLEAN if lines and all(w in pat.upper() for w in ("KEY", "TOKEN", "SECRET", "PASS")) else same
            if lines and any(o == "--only-matching" or re.match(r"-[a-zA-Z]*o", o) for o in opts):
                if names_pattern(pat): return only_names
            if kind == "env" and any(re.match(r"-\d*[ABC]|-\d+$|--(context|after|before)", o) for o in opts): return same
            if kind == "env": return ("lines", None) if selects_secret(pat) else CLEAN
        return same

    # -- code in other languages
    def awk(self, rest, si):
        idents = set(); i = 0; fs = ""; prog = None
        while i < len(rest):
            a = rest[i]; i += 1
            m = re.match(r"-(v|F|f)(.*)", a, re.S)
            if m and prog is None:
                v = m.group(2)
                if not v and i < len(rest): v = rest[i]; i += 1
                if m.group(1) == "F": fs = v
                elif m.group(1) == "v" and "=" in v:
                    k, v = v.split("=", 1)
                    if SEC in v: idents.add(k)
            elif prog is None: prog = a
            elif "=" in a and SEC in a: idents.add(a.split("=")[0])
            else: si = join(si, self.read_file(a))
        prog = prog or ""
        if si[0]:
            pats = re.findall(r"/((?:[^/\\]|\\.)+)/", prog)
            if si[0] == "env" and pats and not any(selects_secret(p) for p in pats): si = CLEAN
            elif "{" not in prog: return ("value", None)
        names_only = si[0] in ("env", "lines") and fs in ("=", "[=]")
        return ("value", None) if Code(self, "awk", prog, idents, si[0], names_only).leaks() else (None, None)
    def jq(self, rest, si):
        idents = set(); prog = None; i = 0
        for a in [a for a in rest if not a.startswith("-")][1:]: si = join(si, self.read_file(a))
        if si[0]: return CLEAN if any(re.fullmatch(r"\s*(\.\s*\|\s*)?length\s*", a) for a in rest) else (si[0], None)
        while i < len(rest):
            a = rest[i]; i += 1
            if a in ("--arg", "--argjson"):
                if SEC in "".join(rest[i + 1:i + 2]): idents.add(rest[i])
                i += 2
            elif a.startswith("-") and a not in ("--args",): pass
            elif prog is None: prog = a
        if any(SEC in a for a in rest) and "$ARGS" in (prog or "") : return ("value", None)
        return ("value", None) if Code(self, "jq", prog or "", idents).leaks(True) else (None, None)
    def lang(self, lang, rest, si):
        i = 0; code = None; implicit = False; idents = set()
        flag = {"py": r"-[a-zA-Z]*c", "js": r"-e|-p|-pe|--eval|--print|eval", "rb": r"-\w*e", "pl": r"-\w*[eE]", "php": r"-r"}[lang]
        if lang == "py" and "-m" in rest[:3]:
            mod = rest[rest.index("-m") + 1:][:1]
            return (si if mod in (["base64"], ["json.tool"], ["quopri"]) else CLEAN), CLEAN
        if lang == "py" and "-c" in rest[1:-1] and rest[0].endswith("manage.py"): rest = rest[rest.index("-c"):]
        while i < len(rest):
            a = rest[i]; i += 1
            m = re.match(r"(" + flag + r")(=?)(.*)", a, re.S)
            if m and (m.group(1) == a or m.group(3)):
                if lang == "js" and "p" in a[:3] and a[:3] in ("-p", "-pe", "--p"): implicit = True
                if lang in ("pl", "rb") and re.match(r"-\w*p", m.group(1)): implicit = True
                more = m.group(3) if m.group(3) else rest[i] if i < len(rest) else ""
                if not m.group(3): i += 1
                code = more if code is None else code + "\n" + more
                if lang not in ("pl", "rb"): break
            elif a in ("-W", "-X", "-r", "--require", "-I", "-M") and len(a) == 2: i += 1
            elif a.startswith("-") and a != "-": pass
            else: i -= 1; break
        args = rest[i:]
        if code is None:
            f = si if not args or args[0] == "-" else self.read_file(args[0])
            if not f[1] and not f[0]: return CLEAN, CLEAN
            code = f[1] or ""; si = CLEAN; args = args[1:]
        if implicit and si[0] in ("env", "lines") and re.fullmatch(r"\s*s/=\.\*\$?/[^/$&\\]*/g?;?\s*", code): return (None, NAMES), CLEAN
        if implicit and si[0] and lang in ("pl", "rb"): return (si[0], None), CLEAN       # perl -pe, ruby -pe print every line
        if any(SEC in a for a in args): idents |= {"argv", "ARGV"}
        return (("value", None) if Code(self, lang, code, idents, si[0]).leaks(implicit) else CLEAN), CLEAN

# ------------------------------------ one-liners in python, node, ruby, perl...
Q = r"[bru]?\"[^\"\n]*\"|[bru]?\x27[^\x27\n]*\x27|`[^`]*`"
ARG = r"\s*(" + Q + r"|[^\]\)\},\n]*?)\s*"
PRINTS = {"py": r"p?print|sys\.exit|exit|pp|raise\s+\w+|(?:logging|logger|log)\.\w+|(?:os|sys\.std\w+(?:\.buffer)?)\.write|json\.dump(?=\([^\n]*stdout)",
          "js": r"console\.\w+|process\.std\w+\.write|Deno\.std\w+\.write\w*|throw\s+new\s+\w+",
          "rb": r"puts|print|printf|p|pp|warn|abort|raise|STDOUT\.\w+|STDERR\.\w+|\$std\w+\.\w+", "pl": r"print|printf|say|warn|die",
          "php": r"echo|print|printf|print_r|var_dump|var_export|die|exit|error_log", "awk": r"print|printf", "jq": r"\x00"}
ACCESS = {"py": r"(?:os\.)?environb?\s*\[" + ARG + r"\]|(?:os\.)?environb?\.(?:get|pop)\(" + ARG + r"(?:,[^()]*)?\)|(?:os\.)?getenvb?\(" + ARG + r"(?:,[^()]*)?\)",
          "js": r"(?:process|Bun|import\.meta)\.env(?:\?)?\.(\w+)|(?:process|Bun)\.env(?:\?\.)?\[" + ARG + r"\]|Deno\.env\.get\(" + ARG + r"\)",
          "rb": r"ENV\[" + ARG + r"\]|ENV\.fetch\(" + ARG + r"(?:,[^()]*)?\)", "pl": r"\$ENV\{" + ARG + r"\}",
          "php": r"\$_(?:ENV|SERVER)\[" + ARG + r"\]|getenv\(" + ARG + r"\)", "awk": r"ENVIRON\s*\[" + ARG + r"\]",
          "jq": r"(?:\$ENV|(?<![\w.])env)\s*\.\s*\"?(\w+)\"?|(?:\$ENV|(?<![\w.])env)\s*\[" + ARG + r"\]"}
DUMP = {"py": r"(?:os\.)?environb?\b(?!\s*\[|\.(?:get|pop|keys|update|setdefault)\b)", "js": r"(?:process|Bun)\.env\b(?!\s*(?:\?\.|\.|\[))|Deno\.env\.toObject\(\)",
        "rb": r"\bENV\b(?!\s*\[|\.(?:fetch|key|keys|include|has_key)\b)", "pl": r"%ENV\b", "php": r"\$_(?:ENV|SERVER)\b(?!\s*\[)|getenv\(\s*\)|phpinfo\(",
        "awk": r"\x00", "jq": r"\$ENV\b(?!\s*[.\[])|(?<![\w.$])env\b(?!\s*[.\[])"}
LOOP = {"py": r"\bin\s+(?:sorted\(|list\()?(?:os\.)?environ", "js": r"\bin\s+process\.env|keys\(process\.env", "rb": r"ENV\.(?:each|map|keys)", "pl": r"%ENV",
        "php": r"foreach\s*\(\s*(?:\$_ENV|getenv)", "awk": r"\bin\s+ENVIRON", "jq": r"\x00"}
# calls whose result still contains the value of their argument
KEEPS = set("str repr format join print json dumps stringify string entries values fromentries dict b64encode b64decode encode decode urlsafe_b64encode "
            "hexlify quote strip reversed from btoa assign concat pprint pformat map foreach filter next iter upper lower replace tostring inspect puts strrev "
            "base64_encode json_encode bin2hex implode reverse uc lc trim list sorted tuple set enumerate items copy bytes bytearray split array ucfirst "
            "echo tojson sprintf toupper tolower chr ord encode_base64 strict_encode64 encode64 urlencode fsencode vars dumper to_s to_str dump".split())
SAFE_AFTER = re.compile(r"\s*(?:is\b|not\s+in\b|in\b|[=!]==?|<|>|\?(?![.?])|&&|and\b|\??\.(?:length|size|bytesize|empty\?|nil\?|startswith|endswith|startsWith|endsWith|includes|isalnum|isdigit|count|find|index|indexOf|"
                        r"start_with\?|end_with\?|keys)(?!\w)|\|\s*(?:length|type|keys|has|startswith|test|not|utf8bytelength)\b(?!\s*,))")
SAFE_BEFORE = re.compile(r"(?:!|\b(?:not|typeof|if|unless|defined\??|exists|in|import|keys|scalar|length|len)[\s(]*)(?:os\.)?$")

METHOD = re.compile(r"\s*\??\.(\w+)(?:\(([^()]*)\))?"); INDEX = re.compile(r"\s*\[([^\]]*)\]"); PAREN = re.compile(r"\s*\(")
PLAIN_FIELD = re.compile(r"(?:\[[\"\x27]|\.)(?:url|name|id|status|status_code|host|user|email|port|data|model|text|json)\b")
WHOLE_ENV = re.compile(r"(?:os\.)?environb?(?!\w|\s*\[|\.(?:items|values|get))|process\.env(?![\w.\[])")
REGEX = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/\w*")
SUBST = re.compile(r"(?:s|tr|y)([/|,#!])(?:(?!\1)[^\\\n]|\\.)*\1(?:(?!\1)[^\\\n]|\\.)*\1\w*|m([/|,#!])(?:(?!\2)[^\\\n]|\\.)*\2\w*")

class Code:
    def scan(self, code):
        """Blanks out comments and records, for every position, the string literal and the open parenthesis around it."""
        lang = self.lang; n = len(code); out = list(code); str_at = [None] * (n + 1); open_at = [-1] * (n + 1)
        stack = []; close = {}; q = None; base = 0; i = 0; prev = ""     # prev: last character that is not a blank
        one_line = lang in ("py", "js", "awk"); hash_comment = lang in ("py", "rb", "pl", "php", "awk"); slash_comment = lang in ("js", "php")
        def blank(a, b):
            for k in range(a, b): out[k] = "\n" if code[k] == "\n" else " "; open_at[k] = stack[-1] if stack else -1
        while i < n:
            c = code[i]; open_at[i] = stack[-1] if stack else -1
            if q is None:
                if hash_comment and c == "#" and (lang not in ("rb", "pl") or i == 0 or code[i - 1] in " \t\n;{}(),") or slash_comment and code.startswith("//", i):
                    j = code.find("\n", i); j = n if j < 0 else j; blank(i, j); i = j; continue
                if slash_comment and code.startswith("/*", i):
                    j = code.find("*/", i + 2); j = n if j < 0 else j + 2; blank(i, j); i = j; continue
                if c == "/" and lang in ("js", "rb", "pl", "awk") and (prev in "" or prev in "(,=:[!&|?{};~\n"):       # a regular expression
                    m = REGEX.match(code, i)
                    if m:
                        for k in range(i, m.end()): str_at[k] = i; open_at[k] = open_at[i]
                        i = m.end(); prev = "/"; continue
                if lang == "pl" and c in "smty" and (i == 0 or not re.match(r"[\w$@%>-]", code[i - 1])):
                    m = SUBST.match(code, i)
                    if m:
                        for k in range(i, m.end()): open_at[k] = open_at[i]
                        i = m.end(); prev = "/"; continue
                if c in "\"\x27`" and lang != "jq":
                    q = (c * 3 if lang == "py" and code.startswith(c * 3, i) else c, i); base = len(stack); str_at[i] = i
                    if len(q[0]) == 3:
                        for k in (1, 2): str_at[i + k] = i; open_at[i + k] = open_at[i]
                        i += 2
            else:
                str_at[i] = q[1]
                if c == "\\" and i + 1 < n: i += 1; str_at[i] = q[1]; open_at[i] = open_at[i - 1]
                elif code.startswith(q[0], i) or c == "\n" and one_line and q[0] in ("\"", "\x27"):
                    for k in range(len(q[0])): str_at[i + k] = None; open_at[i + k] = open_at[i]
                    i += len(q[0]) - 1
                    for o in stack[base:]: close[o] = i
                    del stack[base:]; q = None; base = 0
            if c == "(": stack.append(i)
            elif c == ")" and len(stack) > base: close[stack.pop()] = i + 1
            if c not in " \t": prev = c
            i += 1
        if q:                                                         # never closed: do not let it hide the rest
            for k in range(q[1], n): str_at[k] = None
        open_at[n] = stack[-1] if stack else -1
        for o in stack: close[o] = n
        self.str_at, self.open_at, self.close = str_at, open_at, close
        return "".join(out)
    def __init__(self, sh, lang, code, idents=(), stdin=None, names_only=False):
        self.sh = sh; self.lang = lang; self.ids = set(idents); self.stdin = stdin; self.names_only = names_only
        code = self.scan(code)
        if lang in ("py", "js", "rb"):                                # e = os.environ; from os import environ as e
            for m in re.finditer(r"\b(\w+)\s*=\s*(os\.environ|process\.env|ENV)\s*(?=[;\n]|$)|import\s+(environ|getenv)\s+as\s+(\w+)", code):
                a, b = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), "os." + m.group(3))
                code = code[:m.end()] + re.sub(r"(?<![\w.])" + a + r"(?=\s*[\[.(])", lambda _: b, code[m.end():])
        if lang == "js" and re.search(r"\{[^}]*\benv\b[^}]*\}\s*(?:=\s*process\b(?!\.)|from\s*[\"\x27](?:node:)?process)", code):
            code = re.sub(r"(?<![\w.$])env(?=\s*(?:\?\.|\.|\[|\)))", "process.env", code)
        self.defs = {}; self.returns = set()                          # functions defined here: name -> parameters
        for m in re.finditer(r"\b(?:def|function|fn|sub)\s+(\w+)\s*\(([^()]*)\)|\b(\w+)\s*=\s*(?:async\s*)?(?:function\s*)?(?:\(([^()]*)\)|(\w+))\s*(?:=>|\{)", code):
            self.defs[m.group(1) or m.group(3)] = re.findall(r"\$?\b([A-Za-z_]\w*)\s*(?:[:=][^,]*)?(?:,|$)", m.group(2) or m.group(4) or m.group(5) or "")
        self.code = code = self.scan(code)
        self.owners = [(m.start(), m.group(1) or m.group(2)) for m in
                       re.finditer(r"\b(?:def|function|sub)\s+(\w+)|\b(\w+)\s*=\s*(?:async\s*)?(?:function|\([^()]*\)\s*=>|\w+\s*=>)", code)]
        lits = " ".join(re.findall(Q, code))
        self.dynamic = any(sh_secret(sh, n) for n in re.findall(r"\w+", lits)) or bool(re.search(LOOP[lang], code))
    def real(self, pos):
        s = self.str_at[pos]
        return s is None or s == pos or self.lang in ("pl", "php") or "{" in self.code[s:pos]
    def hits(self, src, lo, hi):
        """Sources that start in [lo, hi) and are still readable in the expression that begins at lo."""
        i = bisect.bisect_left(src, (lo, 0))
        while i < len(src) and src[i][0] < hi:
            if self.exposed(src[i][0], src[i][1], lo): yield src[i]
            i += 1
    def hit(self, src, lo, hi): return next(self.hits(src, lo, hi), None) is not None
    def args_end(self, i):                                            # i: just after an opening parenthesis
        return self.close[i - 1] - 1 if i - 1 in self.close else self.end(i, "")
    def sources(self):
        out = [m.span() for m in re.finditer(SEC, self.code)]
        for m in re.finditer(ACCESS[self.lang], self.code):
            a = next((g for g in m.groups() if g is not None), "")
            a = re.sub(r"\\([\"\x27])", r"\1", a)
            lit = re.fullmatch(Q, a) or self.lang in ("pl",) and re.fullmatch(r"\w+", a) or m.group(1) and self.lang in ("js", "jq")
            name = re.sub(r"^[bru]?[\"\x27`]|[\"\x27`]$", "", a)
            if (sh_secret(self.sh, name) if lit else self.dynamic and a) and self.real(m.start()): out.append(m.span())
        out += [m.span() for m in re.finditer(DUMP[self.lang], self.code) if self.real(m.start())]
        argv = self.ids & {"argv", "ARGV"}; names = sorted(self.ids - argv, key=len, reverse=True)
        pats = [r"(?<!\w)(?:argv|ARGV)"] if argv else []
        if names: pats.append(r"(?<![\w.])(?:" + "|".join(map(re.escape, names)) + ")")
        for p in pats:
            for m in re.finditer(p + r"\b(?!\s*=[^=]|\s*:=)", self.code):
                s = self.str_at[m.start()]
                if PLAIN_FIELD.match(self.code, m.end()): continue
                if s is None or re.search(r"(\{|\$)\s*$", self.code[max(s, m.start() - 40):m.start()]) or "{" in self.code[s:m.start()] and self.lang in ("py", "js", "rb"): out.append(m.span())
        for n in self.returns:
            out += [m.span() for m in re.finditer(r"(?<![\w.])(?<!def )(?<!function )" + n + r"\([^()]*\)", self.code)]
        for n, f in self.sh.files.items():                            # a file that this command filled with a secret
            if f[0]: out += [m.span() for m in re.finditer(r"(?:open|readFileSync|File\.read|file_get_contents)\(\s*[\"\x27](?:\./)?" + re.escape(n) + r"[\"\x27][^()]*\)", self.code)]
        if self.stdin:
            pat = {"py": r"sys\.stdin(?:\.buffer)?(?:\.read\w*\(\))?|(?<!\w)input\(\)", "awk": r"\$\w+" if not self.names_only else r"\$(?!1\b)\w+",
                   "js": r"readFileSync\([^()]*\)", "rb": r"STDIN\.\w+|\$stdin\.\w+|gets|\$_|ARGF\.\w+", "pl": r"<STDIN>|<>|\$_", "php": r"STDIN|php://stdin", "jq": r"\x00"}[self.lang]
            out += [m.span() for m in re.finditer(pat, self.code)]
        return sorted(set(out))
    def exposed(self, a, b, start):
        """Is the value at [a, b) still readable in the expression that begins at start?"""
        code = self.code; o = self.open_at[a]
        if SAFE_BEFORE.search(code[max(start, a - 60):a]): return False
        while True:
            while True:
                m = METHOD.match(code, b)
                if m and m.group(1) == "split" and re.match(r"[\"\x27]=[\"\x27]", m.group(2) or "") and code.startswith("[0]", m.end()): return False
                if m and m.group(1) in ("slice", "substring", "substr") and short(m.group(2) or ""): return False
                if not m or m.group(1).lower() not in KEEPS: break
                b = m.end()
            m = INDEX.match(code, b)
            if m and short(m.group(1).replace("..", ",").replace(":", ",") if not m.group(1).startswith(":") else "0," + m.group(1)[1:]): return False
            if SAFE_AFTER.match(code, b): return False
            if o < start: return True
            m = re.search(r"([\w$?!]+)\s*$", code[max(start, o - 60):o]); name = m.group(1).lower() if m else ""
            e = self.close.get(o, len(code))
            if name in ("substr", "mb_substr"):
                if short(",".join(code[b:e - 1].split(",")[1:]), 1): return False
            elif name in ("list", "sorted", "set", "tuple", "len") and re.fullmatch(r"(?:os\.)?environb?", code[a:b]): return False
            elif name and name not in KEEPS and name not in ("if", "and", "or", "return"): return False
            b = e; o = self.open_at[o]
    def end(self, i, stops):
        depth = 0; code = self.code
        while i < len(code):
            c = code[i]
            if self.str_at[i] is None or c in "\"\x27`" and self.str_at[i] == i:
                if self.str_at[i] is None:
                    if c in "([{": depth += 1
                    elif c in ")]}":
                        depth -= 1
                        if depth < 0: return i
                    elif c in stops and not depth: return i
            i += 1
        return i
    def leaks(self, implicit=False):
        code = self.code; lang = self.lang
        prints = [m.end() for m in re.finditer(r"(?<![\w.$])(?:" + PRINTS[lang] + r")(?![\w])", code) if self.str_at[m.start()] is None]
        if lang != "jq":                                              # shell commands started from the code
            texts = []
            for m in re.finditer(r"\b(?:system|popen|Popen|run|call|check_output|check_call|getoutput|getstatusoutput|exec\w*|spawn\w*|shell_exec|passthru)\b[\s(\[]*[a-z]?((?:" + Q + r")(?:\s*,\s*\[?\s*(?:" + Q + r"))*)", code):
                words = [w.lstrip("bru")[1:-1] for w in re.findall(Q, m.group(1))]
                texts += [words[0], words]
            if lang in ("rb", "pl", "php"): texts += re.findall(r"`([^`]*)`", code) + re.findall(r"%x[({\[]([^)}\]]*)", code)
            for t in texts:
                try: o, e = self.sh.source(t) if isinstance(t, str) else self.sh.run(t, CLEAN)
                except (ValueError, IndexError, AttributeError): continue
                if o[0] or e[0]: return True
        if ENVIRON.search(code) and (prints or implicit): return True
        for m in re.finditer(r"for\s*\(?\s*(?:const|let|var)?\s*[\[(]?\s*\w+\s*,\s*(\w+)[\])]*\s+(?:in|of)\s+[^:\n]*?(?:environ\S*\.items|entries\(process\.env)", code): self.ids.add(m.group(1))
        for m in re.finditer(r"(?:entries\(process\.env\)[^;]*?|ENV\.(?:each|map|sort)\w*\s*(?:\{|do)\s*)[(|\[]+\s*\w+\s*,\s*(\w+)", code): self.ids.add(m.group(1))
        for m in re.finditer(r"foreach\s*\(\s*(?:\$_ENV|getenv\(\))\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)", code): self.ids.add(m.group(1))
        for m in re.finditer(r"\{([^{}]*)\}\s*=\s*process\.env", code):
            for part in m.group(1).split(","):
                k = [x.strip() for x in part.split(":")]
                if sh_secret(self.sh, k[0].split("=")[0].strip()): self.ids.add(k[-1].split("=")[0].strip())
        if self.stdin and lang == "js":
            if re.search(r"process\.stdin\.pipe\(\s*process\.std", code): return True
            self.ids.update(re.findall(r"\.on\(\s*[\"\x27]data[\"\x27]\s*,\s*\(?(\w+)", code))
        calls = list(re.finditer(r"(?<![\w.])(?<!def )(?<!function )(" + "|".join(map(re.escape, self.defs)) + r")\(", code)) if self.defs else []
        for _ in range(6):
            self.ids -= {"self", "cls", "this", "None", "True", "False", "null"}
            before = len(self.ids) + len(self.returns); src = self.sources()
            for m in re.finditer(r"(?<![\w.\]])\$?([A-Za-z_]\w*(?:\.\w+)*)(?:\[[^\]\n]*\])*((?:[ \t]*,[ \t]*\w+)*)[ \t]*(?::[ \t]*[\w.\[\]]+[ \t]*)?(?:\|\||\?\?|\+|:|\.)?=(?![=~>])", code):
                if self.str_at[m.start()] is not None or not src: continue
                e = self.end(m.end(), ";\n" if m.group(2) else ";\n,")
                if self.hit(src, m.end(), e): self.ids |= {m.group(1)} | set(re.findall(r"\w+", m.group(2)))
            for m in re.finditer(r"(?<![\w.])(\w+)\.(?:append|push|add|extend|insert|update|unshift)\(", code):
                if self.hit(src, m.end(), self.args_end(m.end())): self.ids.add(m.group(1))
            for m in calls:
                params = self.defs[m.group(1)]
                for h in self.hits(src, m.end(), self.args_end(m.end())):
                    before_it = code[m.end():h[0]]; args = [""]; depth = 0
                    for ch in before_it:
                        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(ch, 0)
                        if ch == "," and not depth: args.append("")
                        else: args[-1] += ch
                    kw = re.match(r"\s*(\w+)\s*=(?!=)", args[-1])
                    self.ids.update([kw.group(1)] if kw else params[len(args) - 1:len(args)] or params[-1:])
            for m in re.finditer(r"\breturn\b", code):
                k = bisect.bisect_left(self.owners, (m.start(), ""))
                if k and self.hit(src, m.end(), self.end(m.end(), ";\n")): self.returns.add(self.owners[k - 1][1])
            for m in re.finditer(r"\bfor\s*\(?\s*(?:const |let |var )?\s*(\w+)\s+(?:in|of)\s+", code):
                e = self.end(m.end(), ":;\n")
                if any(not WHOLE_ENV.match(code, a) for a, _ in self.hits(src, m.end(), e)):
                    self.ids.add(m.group(1))
            if len(self.ids) + len(self.returns) == before: break
        src = self.sources()
        if implicit: prints.append(0)
        for p in prints:
            m = PAREN.match(code, p) if p or not implicit else None
            s = m.end() if m else p
            e = self.args_end(s) if m else self.end(s, ";\n" if p or not implicit else "")
            if self.stdin and lang in ("awk", "pl", "rb") and re.fullmatch(r"\s*((uc|lc|reverse)(first)?)?\s*", code[s:e]): return True
            if self.hit(src, s, e): return True
        return False

def short(args, first=0):
    n = [x.strip() for x in args.split(",")]
    if first and len(n) < 2: return False
    try:
        if len(n) == 1 or n[1] == "": return -MAX_PREFIX <= int(n[0]) < 0
        return len(n) == 2 and 0 <= int(n[1]) - (0 if first else int(n[0] or 0)) <= MAX_PREFIX
    except ValueError: return False
def short_formats(args):
    """printf arguments, without a secret that the format cuts to a short prefix (%.4s)."""
    conv = [m for m in re.finditer(r"%%|%[-+ #0]*[\d*]*(?:\.(\d+))?[a-zA-Z]", args[0]) if m.group(0) != "%%"]
    if not conv: return args
    return args[:1] + [UNK if conv[i % len(conv)].group(1) and int(conv[i % len(conv)].group(1)) <= MAX_PREFIX else a for i, a in enumerate(args[1:])]
def sh_secret(sh, name): return SEC in sh.value(name) if name else False

# ------------------------------------------------------------------------ main
ANALYSIS_LIMIT, FALLBACK_LIMIT = 0.8, 0.3                               # seconds
class Timeout(BaseException): pass                                      # not an Exception: nothing below may swallow it

def limited(seconds, f, *args):
    def stop(*_): raise Timeout()
    signal.signal(signal.SIGALRM, stop); signal.setitimer(signal.ITIMER_REAL, seconds)
    try: return f(*args)
    finally: signal.setitimer(signal.ITIMER_REAL, 0)

def analyse(c):
    """-> the part of the command that prints a secret, or None. Raises when the command cannot be analysed."""
    sh = Shell(); sh.src = c
    out, err = sh.lst(Parser(c).top())
    return sh.src if out[0] or err[0] else None

def fallback(c):
    """Text patterns, used only when the command cannot be parsed or takes too long."""
    v = r"\w{0,60}(?:" + WORDS + r")"
    for p in (r"\b(?:echo|printf|print)\b[^|;\n]{0,500}?\$\{?" + v, r"\bprintenv\s{1,9}" + v, r"<<<\s{0,9}\"?\$\{?" + v, r"\b(?:declare|typeset)\s{1,9}-p\s{1,9}" + v,
              r"(?:print|console\.\w{1,9}|puts|echo|write)\b[^\n]{0,200}?(?:environ|getenv|process\.env|ENV)\b[^\n]{0,20}?" + v, r"\bnode\s[^\n]{0,40}?-p\s[^\n]{0,20}?process\.env\b[^\n]{0,3}?" + v,
              r"(?:^|[;&|(\n])[ \t]{0,20}(?:sudo\s+)?(?:env|printenv|export -p|declare -p)[ \t]{0,20}(?:$|[;&)\n]|\|\s{0,9}(?:sort|cat|less|more|head|tail)\b)",
              r"\b(?:env|set|export -p)\b[^|\n]{0,200}\|\s{0,9}grep[^|\n]{0,200}(?:KEY|TOKEN|SECRET|PASS)", r"\$\{" + v + r"\w{0,60}:-"):
        m = re.search(p, c)
        if m: return m.group(0)

def check(c):
    try: return limited(ANALYSIS_LIMIT, analyse, c)
    except (Exception, Timeout): pass
    try: return limited(FALLBACK_LIMIT, fallback, c)
    except Timeout: return "(command too long to analyse)" if re.search(r"\$\{?\w{0,60}(?:" + WORDS + ")", c) else None

def main():
    try: d = json.load(sys.stdin)
    except Exception: return
    if not isinstance(d, dict) or d.get("tool_name") != "Bash": return
    c = (d.get("tool_input") or {}).get("command") or ""
    if "SECRET_PRINT_OK" in c: return
    hit = check(re.sub(r"[\x00-\x04]", "", c.replace("\r\n", "\n")))
    if hit: print(" ".join(hit.split())[:80].encode("ascii", "replace").decode())
if __name__ == "__main__": main()
PY

RES=$(printf '%s' "$INPUT" | python3 -I -c "$ANALYZER" 2>/dev/null)
[ -z "$RES" ] && exit 0

{
  printf '%s\n' "BLOCKED - this command would PRINT the value of a secret variable into the transcript"
  printf '   match: %s\n' "$RES"
  cat <<'EOF'

The transcript is a file on disk that gets stored, summarized and shared - a key
printed into it is a leaked key. Field incident 08/2026: `echo ${MY_API_KEY:-MISSING}`
printed a full key while every literal-pattern secret scanner stayed silent.

INSTEAD:
  exists?        [ -n "$MY_API_KEY" ] && echo set || echo missing
  length/prefix: echo "${#MY_API_KEY} chars, prefix $(printf %s "$MY_API_KEY" | cut -c1-4)..."
  use it:        pass it straight to the tool (curl -H "Authorization: Bearer $MY_API_KEY" ...)
                 without echoing it first.

Bypass (deliberate, your own risk): add SECRET_PRINT_OK to the command.
Disable: touch $HOME/.claude/hooks/SECRET_EXPANSION_GUARD_OFF
Gate: Wizalnut Quality Gates · pretooluse_secret_expansion_guard.sh
EOF
} >&2
exit 2
