#!/usr/bin/env bash
# Canary test for pretooluse_secret_expansion_guard.sh
#   bash test_pretooluse_secret_expansion_guard.sh          # tests the hook next to this folder
#   QG_HOOKS_DIR=/path/to/hooks bash test_pretooluse_secret_expansion_guard.sh
# Exit 2 = block, 0 = allow. No real keys: only variable NAMES are used.
# Nothing below is executed: each command is only handed to the hook as text.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
HOOKS_DIR="${QG_HOOKS_DIR:-$(dirname "$HERE")}"
HOOK="$HOOKS_DIR/pretooluse_secret_expansion_guard.sh"
[ -f "$HOOK" ] || { echo "❌ hook not found: $HOOK"; exit 1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/qg_secret_exp.XXXXXX"); trap 'rm -rf "$T"' EXIT
OK=0; BAD=0
FAKE_HOME="$T/home"; mkdir -p "$FAKE_HOME/.claude/hooks"; touch "$FAKE_HOME/.claude/hooks/SECRET_EXPANSION_GUARD_OFF"

t() { # t <description> <expected_exit> <tool_name> <command> [home]
  local rc
  python3 -c 'import json, sys
print(json.dumps({"session_id": "gate-canary", "hook_event_name": "PreToolUse",
                  "tool_name": sys.argv[1], "tool_input": {"command": sys.argv[2]}}))' "$3" "$4" > "$T/payload.json"
  HOME="${5:-$HOME}" bash "$HOOK" < "$T/payload.json" > /dev/null 2> "$T/stderr"; rc=$?
  if [ "$rc" -eq "$2" ]; then echo "  ✅ $1"; OK=$((OK+1))
  else echo "  ❌ $1 - expected $2, got $rc"; head -3 "$T/stderr" | sed 's/^/       /'; BAD=$((BAD+1)); fi
}

cases() { # cases <expected_exit> <group>  - reads "label :: command" or "command" lines, "⏎" = newline
  local rc n=0 bad=0 f label
  rm -rf "$T/cases"; mkdir -p "$T/cases"
  python3 -c 'import io, json, os, sys
for i, line in enumerate(l for l in io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8").read().split("\n") if l):
    label, sep, cmd = line.partition(" :: ")
    if not sep: label = cmd = line
    base = os.path.join(sys.argv[1], "%04d" % i)
    with io.open(base + ".label", "w", encoding="utf-8") as f: f.write(label + "\n")
    with open(base + ".json", "w") as f:
        json.dump({"tool_name": "Bash", "tool_input": {"command": cmd.replace(u"\u23ce", "\n")}}, f)' "$T/cases"
  for f in "$T"/cases/*.json; do                      # eight at a time
    { bash "$HOOK" < "$f" > /dev/null 2>&1; echo $? > "${f%.json}.rc"; } &
    n=$((n+1)); [ $((n % 8)) -ne 0 ] || wait
  done
  wait; n=0
  for f in "$T"/cases/*.json; do
    rc=$(cat "${f%.json}.rc"); n=$((n+1))
    if [ "$rc" -eq "$1" ]; then OK=$((OK+1))
    else IFS= read -r label < "${f%.json}.label"; printf '  ❌ %s: %s - expected %s, got %s\n' "$2" "$label" "$1" "$rc"; bad=$((bad+1)); BAD=$((BAD+1)); fi
  done
  [ "$n" -gt 0 ] || { echo "  ❌ $2: no cases were read"; BAD=$((BAD+1)); }
  echo "  $2: $((n-bad)) of $n as expected"
}

echo "TESTS - pretooluse_secret_expansion_guard.sh"
t 'incident shape: echo ${MY_API_KEY:-MISSING} -> BLOCK'  2 Bash 'echo ${MY_API_KEY:-MISSING}'
t 'echo $OPENAI_API_KEY -> BLOCK'                         2 Bash 'echo $OPENAI_API_KEY'
t 'printenv GITHUB_TOKEN -> BLOCK'                        2 Bash 'printenv GITHUB_TOKEN'
t 'env | grep -i TOKEN -> BLOCK'                          2 Bash 'env | grep -i TOKEN'
t 'printf "%s" "$DB_PASSWORD" -> BLOCK'                   2 Bash 'printf "%s" "$DB_PASSWORD"'
t 'existence check [ -n "$MY_API_KEY" ] -> allow'         0 Bash '[ -n "$MY_API_KEY" ] && echo set || echo missing'
t 'length ${#MY_API_KEY} -> allow'                        0 Bash 'echo "${#MY_API_KEY} chars"'
t 'prefix via cut -c1-4 -> allow'                         0 Bash 'printf %s "$MY_API_KEY" | cut -c1-4'
t 'output to /dev/null -> allow'                          0 Bash 'echo $MY_API_KEY > /dev/null'
t 'plain echo without a secret variable -> allow'         0 Bash 'echo $HOME $PATH'
t 'curl with a Bearer header (no printing) -> allow'      0 Bash 'curl -s -H "Authorization: Bearer $MY_API_KEY" https://api.example.com/v1/items'
t 'bypass marker SECRET_PRINT_OK -> allow'                0 Bash 'echo $MY_API_KEY  # SECRET_PRINT_OK debugging, own risk'
t 'kill switch SECRET_EXPANSION_GUARD_OFF -> allow'       0 Bash 'echo $MY_API_KEY' "$FAKE_HOME"
t 'other tool (Write) -> allow'                           0 Write 'echo $MY_API_KEY'

t 'reported: here-string to cat -> BLOCK' 2 Bash 'cat <<< $MY_API_KEY'
t 'reported: declare -p -> BLOCK' 2 Bash 'declare -p MY_API_KEY'
t 'reported: python os.environ -> BLOCK' 2 Bash 'python3 -c "import os;print(os.environ[\"MY_API_KEY\"])"'

cases 2 'other ways to print -> BLOCK' <<'CASES'
quoted here-string :: cat <<< "$MY_API_KEY"
unquoted here-document :: cat <<EOF⏎key: $MY_API_KEY⏎EOF
typeset -p :: typeset -p GITHUB_TOKEN
bare env :: env
bare printenv :: printenv
bare set :: set
env sorted :: env | sort
export -p :: export -p
bare export with grep :: export | grep -i secret
declare -x with grep :: declare -x | grep TOKEN
env with grep -E :: env | grep -E 'API|DB'
env with a provider name :: env | grep -i openai
set with grep :: set | grep DB_PASSWORD
process environment file :: cat /proc/self/environ
process environment through tr :: tr '\0' '\n' < /proc/self/environ
copy to another variable :: x=$MY_API_KEY; echo "$x"
command substitution :: echo "key is $(printenv MY_API_KEY)"
backticks :: echo `printenv MY_API_KEY`
indirect expansion :: name=MY_API_KEY; echo "${!name}"
indirect expansion in a loop :: for v in MY_API_KEY DB_PASSWORD; do echo "$v=${!v}"; done
bash -c :: bash -c 'echo $MY_API_KEY'
sh -c printenv :: sh -c "printenv DB_PASSWORD"
eval :: eval "echo \$MY_API_KEY"
python getenv :: python3 -c 'import os; print(os.getenv("MY_API_KEY"))'
python environ.get :: python3 -c 'import os; print(os.environ.get("MY_API_KEY", "missing"))'
python f-string :: python3 -c 'import os; print(f"key={os.environ[\"MY_API_KEY\"]}")'
python variable :: python3 -c 'import os; k=os.environ["MY_API_KEY"]; print("key", k)'
python whole environment :: python3 -c 'import os; print(dict(os.environ))'
python here-document :: python3 - <<'EOF'⏎import os⏎print(os.environ["MY_API_KEY"])⏎EOF
python sys.stdout.write :: python3 -c 'import os,sys; sys.stdout.write(os.environ["MY_API_KEY"])'
python subprocess :: python3 -c 'import os; os.system("echo $MY_API_KEY")'
node console.log :: node -e 'console.log(process.env.MY_API_KEY)'
node -p :: node -p 'process.env.MY_API_KEY'
node whole environment :: node -e 'console.log(process.env)'
ruby puts :: ruby -e 'puts ENV["MY_API_KEY"]'
perl print :: perl -e 'print $ENV{MY_API_KEY}'
perl print with newline :: perl -e 'print "$ENV{MY_API_KEY}\n"'
php echo :: php -r 'echo getenv("MY_API_KEY");'
awk ENVIRON :: awk 'BEGIN{print ENVIRON["MY_API_KEY"]}'
awk -v :: awk -v k="$MY_API_KEY" 'BEGIN{print k}'
jq env :: jq -n 'env.MY_API_KEY'
jq $ENV :: jq -n '$ENV.MY_API_KEY'
jq --arg :: jq -n --arg k "$MY_API_KEY" '{key: $k}'
tee from a here-string :: tee /tmp/copy <<< "$MY_API_KEY"
base64 :: echo "$MY_API_KEY" | base64
xxd from a here-string :: xxd <<< "$MY_API_KEY"
rev :: rev <<< $MY_API_KEY
cut that keeps everything :: echo "$MY_API_KEY" | cut -c1-
cut of a long prefix :: echo "$MY_API_KEY" | cut -c1-40
sed that masks one character only :: echo "$MY_API_KEY" | sed 's/./*/'
stderr :: echo "$MY_API_KEY" >&2
only stderr discarded :: echo "$MY_API_KEY" 2>/dev/null
safe check first then a print :: [ -n "$MY_API_KEY" ] && echo "$MY_API_KEY"
length first then a print :: echo ${#MY_API_KEY}; echo $MY_API_KEY
:? inside echo :: echo "${MY_API_KEY:?missing}"
:+ that expands the value :: echo "${MY_API_KEY:+$MY_API_KEY}"
trace with set -x :: set -x; curl -H "Authorization: Bearer $MY_API_KEY" https://api.example.com
trace with bash -x :: bash -xc 'curl -u "user:$DB_PASSWORD" https://api.example.com'
curl -v :: curl -v -H "Authorization: Bearer $MY_API_KEY" https://api.example.com/v1/items
file written and read back :: echo "$MY_API_KEY" > /tmp/k; cat /tmp/k
process substitution :: cat <(echo "$MY_API_KEY")
read :: read -r line <<< "$MY_API_KEY"; echo "$line"
while read over env :: env | while read -r line; do echo "$line"; done
while read with process substitution :: while IFS= read -r l; do echo "$l"; done < <(printenv)
function argument :: show() { echo "$1"; }; show "$MY_API_KEY"
absolute path :: /usr/bin/printenv MY_API_KEY
sudo env :: sudo env
command prefix :: command printenv MY_API_KEY
xargs :: echo "$MY_API_KEY" | xargs echo
braces :: { echo "$MY_API_KEY"; }
subshell :: (cd /tmp && echo "$MY_API_KEY")
inside if :: if [ -n "$MY_API_KEY" ]; then echo "$MY_API_KEY"; fi
default assigned conditionally :: [ -z "$MY_API_KEY" ] && MY_API_KEY=none; echo $MY_API_KEY
variable as a command :: $MY_API_KEY
array :: a=("$MY_API_KEY" x); echo "${a[0]}"
printf -v :: printf -v out '%s' "$MY_API_KEY"; echo "$out"
lower-case name :: echo "$api_key"
case transformation :: echo "${MY_API_KEY^^}"
ps with environment :: ps eww
docker exec env :: docker exec app env
docker exec sh -c :: docker compose exec web sh -c 'echo $DB_PASSWORD'
script written and run :: cat > /tmp/s.py <<'EOF'⏎import os⏎print(os.environ["MY_API_KEY"])⏎EOF⏎python3 /tmp/s.py
pipe to bash :: echo 'echo $MY_API_KEY' | bash
case statement :: case x in x) echo "$MY_API_KEY";; esac
split across lines :: echo \⏎  "$MY_API_KEY"
split quotes :: ec''ho "$MY_API_KEY"
envsubst :: echo 'k=$MY_API_KEY' | envsubst
zsh print :: print -r -- $MY_API_KEY
echo $MY_API_KEY | tee /dev/stderr >/dev/null
echo "$MY_API_KEY" | cat -n | head -5
python3 -c "print('$MY_API_KEY')"
node -e "console.log(process.env['MY_API_KEY'])"
node -e 'const {MY_API_KEY:k}=process.env; console.log(k)'
node -e 'for (const [k,v] of Object.entries(process.env)) console.log(k,v)'
node -e 'process.stdout.write(process.env.MY_API_KEY)'
python3 -c 'import os⏎for k,v in os.environ.items(): print(k,v)'
python3 -c 'import os⏎for k in os.environ:⏎  print(k, os.environ[k])'
python3 -c 'from os import environ as e; print(e["MY_API_KEY"])'
python3 -c 'import os; e=os.environ; print(e["MY_API_KEY"])'
python3 -c 'import os,json; print(json.dumps(dict(os.environ)))'
python3 -c 'import os; n="MY_API_KEY"; print(os.environ[n])'
python3 -c 'import os; print(os.environ["MY_API_KEY"][::-1])'
python3 -c 'import os,base64; print(base64.b64encode(os.environ["MY_API_KEY"].encode()))'
python3 -c 'import os; print("key: %s" % os.environ["MY_API_KEY"])'
python3 -c 'import os; print("key: {}".format(os.environ["MY_API_KEY"]))'
python3 -c 'import os; [print(c) for c in os.environ["MY_API_KEY"]]'
python3 -c 'import os; raise SystemExit(os.environ["MY_API_KEY"])'
python3 -c 'import subprocess; print(subprocess.check_output(["printenv","MY_API_KEY"]))'
python3 -c 'print(open("/proc/self/environ").read())'
perl -le 'print for map {"$_=$ENV{$_}"} keys %ENV'
ruby -e 'ENV.each{|k,v| puts "#{k}=#{v}"}'
ruby -e 'p ENV.to_h'
awk 'BEGIN{for(k in ENVIRON) print k"="ENVIRON[k]}'
jq -n env
jq -n '$ENV'
MY_API_KEY=$MY_API_KEY bash -c 'printenv MY_API_KEY'
X=$MY_API_KEY python3 -c 'import os; print(os.environ["X"])'
X=$MY_API_KEY bash -c 'echo $X'
export X=$MY_API_KEY; printenv X
declare -p | grep MY_API_KEY
(set -o posix; set) | grep KEY
for i in 1; do echo $MY_API_KEY; done | cat
while true; do echo $MY_API_KEY; break; done
f() { printenv MY_API_KEY; }; f
function f { echo $MY_API_KEY; }; f
echo "$(echo "$MY_API_KEY")"
echo "$(<<<"$MY_API_KEY" cat)"
<<< $MY_API_KEY cat
cat <<-EOF⏎	$MY_API_KEY⏎	EOF
a=MY_API_KEY; printenv $a
a=MY_API; b=_KEY; n=$a$b; echo ${!n}
eval echo \$MY_API_KEY
p=echo; $p $MY_API_KEY
"echo" $MY_API_KEY
\echo $MY_API_KEY
nohup printenv MY_API_KEY
timeout 5 printenv MY_API_KEY
env -u FOO printenv MY_API_KEY
echo $MY_API_KEY &
true && { env; } | head
time env
cat /proc/$$/environ
strings /proc/1/environ
xargs -0 -n1 < /proc/self/environ
tail -c +1 <<< $MY_API_KEY
grep . <<< "$MY_API_KEY"
awk '{print}' <<< "$MY_API_KEY"
awk 1 <<< "$MY_API_KEY"
awk '{print $1}' <<< "$MY_API_KEY"
sed -n p <<< "$MY_API_KEY"
python3 -c 'import sys; print(sys.stdin.read())' <<< "$MY_API_KEY"
python3 -c 'import sys; print(sys.argv[1])' "$MY_API_KEY"
perl -pe '' <<< "$MY_API_KEY"
perl -ne 'print' <<< "$MY_API_KEY"
jq -R . <<< "$MY_API_KEY"
dd status=none <<< "$MY_API_KEY"
diff <(echo "$MY_API_KEY") <(echo x)
curl -sv -u "me:$DB_PASSWORD" https://api.example.com
curl --trace-ascii - -d "k=$MY_API_KEY" https://api.example.com
curl -vH "Authorization: Bearer $MY_API_KEY" https://api.example.com
set -x; [ -n "$MY_API_KEY" ]
set -euxo pipefail; login --token "$MY_API_KEY"
set -o xtrace; login "$MY_API_KEY"
echo "$PGPASSWORD"
printf '%q' "$MY_API_KEY"
echo "${MY_API_KEY:0:40}"
echo ${MY_API_KEY:1}
echo ${MY_API_KEY@Q}
echo ${MY_API_KEY%x}
mapfile -t a <<< "$MY_API_KEY"; echo "${a[@]}"
set -- "$MY_API_KEY"; echo "$1"
bash <<'EOF'⏎echo $MY_API_KEY⏎EOF
bash <(echo 'echo $MY_API_KEY')
cat > r.sh <<'EOF'⏎echo $MY_API_KEY⏎EOF⏎chmod +x r.sh; bash r.sh
cat > r.sh <<'EOF'⏎echo $MY_API_KEY⏎EOF⏎chmod +x r.sh && ./r.sh
ssh host.example.com "echo $MY_API_KEY"
kubectl exec pod -- env
kubectl exec pod -- printenv DB_PASSWORD
docker run --rm -e MY_API_KEY alpine printenv MY_API_KEY
echo $MY_API_KEY | tr a-z A-Z
echo $MY_API_KEY | sed 's/x/y/'
echo $MY_API_KEY | grep -o .
env | grep -v PATH
env -0 | tr '\0' '\n'
env | cat
if env | grep KEY; then echo y; fi
test -z "$MY_API_KEY" || echo $MY_API_KEY
python -c 'import os; print(os.environ)'
uv run python -c 'import os; print(os.environ["MY_API_KEY"])'
python3 -c "import os; print({k:v for k,v in os.environ.items() if 'KEY' in k})"
node --eval "console.log(JSON.stringify(process.env, null, 2))"
echo -e "a\n$MY_API_KEY"
echo ${!MY_API_KEY}$MY_API_KEY
coproc cat; echo "$MY_API_KEY"
osascript -e 'x'; echo "$MY_API_KEY"
echo $'x' $MY_API_KEY
printenv | grep -i key
launchctl getenv MY_API_KEY
typeset | grep KEY
echo "$MY_API_KEY" > /dev/stdout
echo "$MY_API_KEY" > /dev/tty
cat < <(echo $MY_API_KEY)
echo x{$MY_API_KEY,y}
echo "$MY_API_KEY" | node -e 'process.stdin.on("data",d=>console.log(d.toString()))'
echo "$MY_API_KEY" | node -e 'process.stdin.pipe(process.stdout)'
echo "$MY_API_KEY" | jq -R 'length, .'
echo "$MY_API_KEY" > key.txt; echo "$(<key.txt)"
echo "$MY_API_KEY" > key.txt; python3 -c 'print(open("key.txt").read())'
echo "$MY_API_KEY" > key.txt; cp key.txt k2.txt; cat k2.txt
echo "$MY_API_KEY" > key.txt; mv key.txt k2.txt; cat k2.txt
python3 -c 'import os; print(vars(os.environ))'
python3 -c 'import os, json; json.dump(dict(os.environ), __import__("sys").stdout)'
python3 - <<'EOF'⏎import os⏎def key():⏎    return os.environ["MY_API_KEY"]⏎print(key())⏎EOF
python3 - <<'EOF'⏎import os⏎def show(v):⏎    print(v)⏎show(os.environ["MY_API_KEY"])⏎EOF
python3 - <<'EOF'⏎import os⏎class C:⏎    pass⏎c = C()⏎c.key = os.environ["MY_API_KEY"]⏎print(c.key)⏎EOF
python3 - <<'EOF'⏎import os⏎d = {}⏎d["k"] = os.environ["MY_API_KEY"]⏎print(d)⏎EOF
python3 - <<'EOF'⏎import os⏎parts = []⏎parts.append(os.environ["MY_API_KEY"])⏎print(parts)⏎EOF
python3 - <<'EOF'⏎import os⏎a, b = os.environ["MY_API_KEY"], 1⏎print(a)⏎EOF
python3 - <<'EOF'⏎import os⏎key: str = os.environ["MY_API_KEY"]⏎print(key)⏎EOF
node --input-type=module -e 'import {env} from "process"; console.log(env.MY_API_KEY)'
node -e 'const {env}=process; console.log(env.MY_API_KEY)'
npx tsx -e 'console.log(process.env.MY_API_KEY)'
tsx -e 'console.log(process.env.MY_API_KEY)'
npx ts-node -e 'console.log(process.env.MY_API_KEY)'
npx dotenv -- printenv MY_API_KEY
npx dotenv-cli -e .env -- env
uv run --with requests python -c 'import os; print(os.environ["MY_API_KEY"])'
uv run --env-file .env python -c 'import os; print(os.environ["MY_API_KEY"])'
python manage.py shell -c 'import os; print(os.environ["DB_PASSWORD"])'
rails runner 'puts ENV["MY_API_KEY"]'
bundle exec ruby -e 'puts ENV["MY_API_KEY"]'
perl -MData::Dumper -e 'print Dumper(\%ENV)'
fish -c 'echo $MY_API_KEY'
compgen -e | while read v; do echo "$v=${!v}"; done
for v in $(compgen -e); do echo "$v=${!v}"; done
for v in $(compgen -v | grep KEY); do echo "$v=${!v}"; done
for v in $(env | cut -d= -f1); do echo "$v: $(printenv $v)"; done
for v in $(env | cut -d= -f1); do printenv "$v"; done
env | grep ^MY_ 
env | grep -i resend
env | grep -i notion
env | grep -i telegram
env | grep -i elevenlabs
env | grep -i openrouter
env | grep -i '^my'
env | grep -iE 'resend|notion'
env | grep -i mistral
env | grep -i datadog
env | grep -i sentry
env | grep -i jira
env | grep -i bot
env | grep -i url
env | grep -i database_url
env | grep -i app
env | grep -A2 PATH
env | grep -C3 NODE_ENV
env | rg resend
env | awk '/RESEND/'
env | awk '/^RESEND/{print $0}'
env | sed -n '/RESEND/p'
env | fzf -f KEY
xargs -0 -L1 -a /proc/self/environ
docker compose exec web node -e 'console.log(process.env.MY_API_KEY)'
docker compose exec web python -c 'import os; print(os.environ["MY_API_KEY"])'
ssh host.example.com <<'EOF'⏎echo $MY_API_KEY⏎EOF
railway run printenv MY_API_KEY
railway run env
heroku run env
heroku run printenv MY_API_KEY
fly ssh console -C 'printenv MY_API_KEY'
op run -- printenv MY_API_KEY
op run --env-file=.env -- env
doppler run -- env
doppler run -- printenv MY_API_KEY
infisical run -- env
direnv exec . env
direnv exec . printenv MY_API_KEY
npm exec -c 'echo $MY_API_KEY'
npx -c 'echo $MY_API_KEY'
nix-shell --run 'echo $MY_API_KEY'
parallel echo ::: "$MY_API_KEY"
watch -n1 'echo $MY_API_KEY'
script -q /dev/null printenv MY_API_KEY
strace -e execve printenv MY_API_KEY
flock /tmp/l printenv MY_API_KEY
retry 3 printenv MY_API_KEY
chronic env
busybox env
busybox printenv MY_API_KEY
cat > c.json <<EOF⏎{"key":"$MY_API_KEY"}⏎EOF⏎jq . c.json
envsubst '$MY_API_KEY' < template.yaml
wget -d --header="Authorization: Bearer $MY_API_KEY" https://api.example.com
http -v GET https://api.example.com "Authorization: Bearer $MY_API_KEY"
set -x; MY_API_KEY=$(cat key.txt)
jq -n 'env | keys, .MY_API_KEY'
yq -n 'strenv(MY_API_KEY)'
yq -n 'env(MY_API_KEY)'
trap 'echo $MY_API_KEY' EXIT
alias s='echo $MY_API_KEY'; s
declare -n r=MY_API_KEY; echo "$r"
echo "$MY_API_KEY" | perl -pe 's/x/y/'
echo "$MY_API_KEY" | python3 -m base64
echo "$MY_API_KEY" | python3 -m json.tool
echo "$DB_PWD"
echo "$MYSQL_PWD"
echo "$JWT"
echo "$GH_PAT"
echo "$token"
echo "$secret"
echo "$my_token"
echo "$db_pass"
docker compose exec -e FOO=1 web python3 -c 'import os; print(os.environ)'
printf '%.4s %s\n' "$MY_API_KEY" "$MY_API_KEY"
printf '%.40s\n' "$MY_API_KEY"
env | sed -E 's/^([^=]+)=(.*)/\1 \2/'
x=$(printenv MY_API_KEY); echo "${x%%=*}"
python3 - <<'EOF'⏎import os⏎def show(name):⏎    print(name, os.environ[name])⏎show("MY_API_KEY")⏎EOF
echo "$MY_API_KEY" > a; mv a b; head b
env | grep -B1 -A1 NODE_ENV
echo "$MY_API_KEY" | perl -ne 'print uc'
echo "$MY_API_KEY" | xargs -I % sh -c 'echo %'
echo "$MY_API_KEY" | xargs -I% echo %
doppler run --command='echo $MY_API_KEY'
env | perl -pe 's/=(.*)/: $1/'
secret in the error message of :? :: : "${MY_API_KEY:?$MY_API_KEY}"
: "${OTHER?bad key $MY_API_KEY}"
env | grep -oE '^MY_API_KEY=.*'
env | grep -oE '^A=|[a-z0-9-]{20,}'
env | grep -oE '^MY_API_KEY\S*'
python3 -c 'import subprocess; subprocess.run("echo $MY_API_KEY", shell=True)'
python3 -c 'import subprocess; subprocess.call(["bash", "-c", "echo $MY_API_KEY"])'
node -e 'require("child_process").spawnSync("printenv",["MY_API_KEY"],{stdio:"inherit"})'
ruby -e 'puts `printenv MY_API_KEY`'
ruby -e 'system "echo $MY_API_KEY"'
perl -e 'system("env")'
python3 - <<'EOF'⏎import os⏎# don't print it⏎print(os.environ["MY_API_KEY"])⏎EOF
python3 - <<'EOF'⏎import os⏎# what's in the environment⏎print(dict(os.environ))⏎EOF
python3 - <<'EOF'⏎import os⏎x = 1  # it's a trailing comment⏎print(os.environ["MY_API_KEY"])⏎EOF
python3 - <<'EOF'⏎"""Say "it's" here (one"""⏎import os⏎print(os.environ["MY_API_KEY"])⏎EOF
python3 - <<'EOF'⏎import os⏎print("a # b", os.environ["MY_API_KEY"])⏎EOF
node - <<'EOF'⏎// what's the key⏎console.log(process.env.MY_API_KEY)⏎EOF
node - <<'EOF'⏎/* what's⏎ the key */⏎console.log(process.env.MY_API_KEY)⏎EOF
node - <<'EOF'⏎const q = s => s.replace(/['"]/g, "")⏎console.log(process.env.MY_API_KEY)⏎EOF
node - <<'EOF'⏎console.log("https://api.example.com", process.env.MY_API_KEY)⏎EOF
ruby - <<'EOF'⏎# what's the key⏎puts ENV['MY_API_KEY']⏎EOF
perl - <<'EOF'⏎# what's the key⏎print $ENV{MY_API_KEY};⏎EOF
perl -e '$x =~ s/"//; print $ENV{MY_API_KEY}'
php -r '// what"s the key⏎echo getenv("MY_API_KEY");'
awk 'BEGIN { # what"s the key⏎print ENVIRON["MY_API_KEY"] }'
cat > /tmp/s.py <<'EOF'⏎import os⏎# don't print it⏎print(os.environ["MY_API_KEY"])⏎EOF⏎python3 /tmp/s.py
python3 - <<'EOF'⏎import os⏎def show(name, value):⏎    print(name, value)⏎show("k", os.environ["MY_API_KEY"])⏎EOF
python3 - <<'EOF'⏎import os⏎def show(name, value):⏎    print(value)⏎show(value=os.environ["MY_API_KEY"], name="k")⏎EOF
CASES

cases 0 'harmless commands -> allow' <<'CASES'
existence with an if :: if [ -z "${MY_API_KEY:-}" ]; then echo missing; else echo set; fi
existence with [[ :: [[ -n "$MY_API_KEY" ]] && echo set
:+ marker :: echo "key: ${MY_API_KEY:+set}"
required check :: : "${MY_API_KEY:?not set}"
length :: echo "${#MY_API_KEY}"
short prefix :: echo "${MY_API_KEY:0:4}..."
last characters :: echo "...${MY_API_KEY: -4}"
hash :: printf %s "$MY_API_KEY" | shasum -a 256
hash from a here-string :: sha256sum <<< "$MY_API_KEY"
character count :: echo -n "$MY_API_KEY" | wc -c
mask :: echo "$MY_API_KEY" | sed 's/./*/g'
prefix through a substitution :: echo "prefix $(printf %s "$MY_API_KEY" | cut -c1-4)"
names only with cut :: env | cut -d= -f1 | sort
names only after grep :: env | grep -i key | cut -d= -f1
names only with sed :: env | grep TOKEN | sed 's/=.*/=***/'
names only with awk :: env | awk -F= '/KEY/{print $1}'
names only with compgen :: compgen -e | grep KEY
quiet grep :: env | grep -q MY_API_KEY && echo set
count grep :: env | grep -c TOKEN
printenv to /dev/null :: printenv MY_API_KEY >/dev/null && echo set
declare -p to /dev/null :: declare -p MY_API_KEY &>/dev/null && echo set
harmless variable :: printenv PATH
env with a harmless pattern :: env | grep -i node_env
env PATH :: env | grep '^PATH='
env running a command :: env NODE_ENV=test npm test
set -euo pipefail :: set -euo pipefail; npm run build
set -x without a secret :: set -x; ls -la
export from a file :: export MY_API_KEY="$(cat ~/.config/example/key)"
load an env file :: set -a; source .env; set +a; npm start
curl header :: curl -sS -H "Authorization: Bearer $MY_API_KEY" https://api.example.com/v1/items | jq .
curl -v without a secret :: curl -v https://example.com
curl with json from jq :: jq -n --arg k "$MY_API_KEY" '{key:$k}' | curl -d @- https://api.example.com
docker login :: echo "$DOCKER_PASSWORD" | docker login -u demo --password-stdin
gh secret set :: gh secret set MY_API_KEY --body "$MY_API_KEY"
write to a file :: echo "MY_API_KEY=$MY_API_KEY" >> .env.local
here-document to a file :: cat > config.ini <<EOF⏎token = $MY_API_KEY⏎EOF
here-document to a tool :: kubectl apply -f - <<EOF⏎password: $DB_PASSWORD⏎EOF
literal in single quotes :: grep -rn 'echo $MY_API_KEY' src/
escaped dollar :: echo "run: export MY_API_KEY=\$MY_API_KEY"
quoted here-document :: cat > demo.sh <<'EOF'⏎echo $MY_API_KEY⏎EOF
commit message :: git commit -m 'block echo $MY_API_KEY'
comment :: ls # echo $MY_API_KEY
python set check :: python3 -c 'import os; print("MY_API_KEY" in os.environ)'
python bool :: python3 -c 'import os; print(bool(os.environ.get("MY_API_KEY")))'
python length :: python3 -c 'import os; print(len(os.environ["MY_API_KEY"]))'
python prefix :: python3 -c 'import os; print(os.environ["MY_API_KEY"][:4])'
python conditional :: python3 -c 'import os; print("set" if os.getenv("MY_API_KEY") else "missing")'
python harmless variable :: python3 -c 'import os; print(os.environ["HOME"])'
python names :: python3 -c 'import os; print(sorted(os.environ))'
python using the key :: python3 -c 'import os,urllib.request as u; r=u.Request("https://api.example.com", headers={"Authorization": os.environ["MY_API_KEY"]}); print(u.urlopen(r).status)'
node boolean :: node -e 'console.log(!!process.env.MY_API_KEY)'
node conditional :: node -p 'process.env.MY_API_KEY ? "set" : "missing"'
node length :: node -e 'console.log((process.env.MY_API_KEY || "").length)'
node names :: node -e 'console.log(Object.keys(process.env))'
harmless names :: echo "$AUTHOR $KEYBOARD_LAYOUT $MAX_TOKENS $SSH_KEY_PATH"
loop variable named key :: for key in a b c; do echo "$key"; done
jq keys :: jq -r '.scripts | keys[]' package.json
plain echo :: echo "done"
git status :: git status --short && git diff --stat
npm test :: npm test 2>&1 | tail -20
grep source :: grep -rn "API_KEY" src/ | head
find :: find . -name '*.py' -not -path './node_modules/*' | xargs wc -l
ps aux :: ps aux | grep node
docker ps :: docker ps --format '{{.Names}}'
awk column :: ls -l | awk '{print $5, $9}'
python one-liner :: python3 -c 'print(sum(range(10)))'
python here-document :: python3 - <<'EOF'⏎import json⏎print(json.dumps({"token": 1}))⏎EOF
virtual environment :: python3 -m venv env && . env/bin/activate
arithmetic loop :: for ((i=0; i<3; i++)); do echo $i; done
case :: case "$1" in start|run) npm start;; *) echo "usage";; esac
function :: build() { npm run build; }; build
ssh :: ssh host.example.com 'systemctl status app'
env | wc -l
env | sort | cut -d= -f1
env | grep -oE '^[^=]+'
env | awk -F= '{print $1}'
env | sed 's/=.*//'
env | grep -E '^(NODE|PATH|HOME)'
printenv HOME USER
which env printenv
conda env list
export PATH="$HOME/bin:$PATH"
declare -f build
declare -a list=(a b c); echo "${list[@]}"
local x=1
TOKEN=$(gh auth token); curl -H "Authorization: Bearer $TOKEN" https://api.example.com
API=$(curl -s https://example.com); echo "$API"
python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])' < package.json
cat package.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])'
node -e 'console.log(process.env.NODE_ENV)'
node -e 'console.log(process.version)'
node -e 'fetch("https://api.example.com",{headers:{Authorization:`Bearer ${process.env.MY_API_KEY}`}}).then(r=>console.log(r.status))'
node -e 'const c=new Client({apiKey:process.env.MY_API_KEY}); c.list().then(r=>console.log(r.data))'
python3 - <<'EOF'⏎import os⏎from example import Client⏎c = Client(api_key=os.environ["MY_API_KEY"])⏎for item in c.list():⏎    print(item.id, item.name)⏎EOF
python3 - <<'EOF'⏎import os, requests⏎key = os.environ.get("MY_API_KEY")⏎if not key:⏎    raise SystemExit("MY_API_KEY is missing")⏎r = requests.get("https://api.example.com", headers={"Authorization": f"Bearer {key}"})⏎print(r.status_code, r.text[:200])⏎EOF
python3 - <<'EOF'⏎import os, requests⏎headers = {"Authorization": "Bearer " + os.environ["MY_API_KEY"]}⏎r = requests.get("https://api.example.com", headers=headers)⏎print(r.json())⏎EOF
python3 -c 'import os; k=os.environ["MY_API_KEY"]; print(len(k), k[:4])'
python3 -c 'import os; assert os.environ["MY_API_KEY"], "missing"'
python3 -c 'import os; print([k for k in os.environ if "KEY" in k])'
python3 -c 'import os,hashlib; print(hashlib.sha256(os.environ["MY_API_KEY"].encode()).hexdigest())'
perl -e 'print length $ENV{MY_API_KEY}'
ruby -e 'puts ENV.key?("MY_API_KEY")'
php -r 'echo strlen(getenv("MY_API_KEY"));'
awk -F: '{print $1}' /etc/passwd
awk '{print length($0)}' <<< "$MY_API_KEY"
test -n "$MY_API_KEY" && echo ok || echo no
echo "$MY_API_KEY" > key.txt
echo "$MY_API_KEY" | pbcopy
echo "$MY_API_KEY" | vercel env add MY_API_KEY production
npx wrangler secret put MY_API_KEY <<< "$MY_API_KEY"
docker run -e MY_API_KEY="$MY_API_KEY" -p 80:80 demo
docker run --rm --env-file .env demo npm test
docker compose exec web npm run env-check
ssh host.example.com
psql "$DATABASE_URL" -c 'select 1'
PGPASSWORD="$DB_PASSWORD" psql -h localhost -c 'select 1'
mysql -p"$DB_PASSWORD" -e 'show tables'
git clone "https://x:$GITHUB_TOKEN@github.com/example/demo.git"
{ env; } > /dev/null
{ env; } > /tmp/e.txt
(env) | wc -l
for k in MY_API_KEY DB_PASSWORD; do [ -n "${!k}" ] && echo "$k set" || echo "$k missing"; done
for k in MY_API_KEY DB_PASSWORD; do printenv "$k" >/dev/null && echo "$k ok"; done
for k in MY_API_KEY DB_PASSWORD; do v="${!k}"; echo "$k: ${#v}"; done
while IFS='=' read -r k v; do echo "$k"; done < <(env)
set -x; npm test; set +x; login "$MY_API_KEY"
set -o pipefail; ls | head
bash -c 'echo hello'
bash script.sh "$MY_API_KEY"
python3 script.py --token "$MY_API_KEY"
tar -xvf a.tar && ls -la | grep key
ls ~/.ssh/*.pub
cat README.md | head -c 200
sed -n '1,20p' hooks/guard.sh
printf '%s\n' "$HOME" | sed 's|/|_|g'
echo "tokens: $TOTAL_TOKENS"
echo "$((3 + 4))"
x=${MY_VAR:-default}; echo "$x"
echo "a (b) c" 'd | e' "f; g"
echo a\;b; echo "it's"
find . -type f -exec grep -l TOKEN {} \;
find . -name "*.js" -print0 | xargs -0 grep -n "process.env"
jq '.env' config.json
jq -r '.environment.name' config.json
gh pr view 3 --json title --jq .title
git log --author="$AUTHOR" --oneline
make test ENV=ci
openssl rand -hex 32
openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" body.json
echo "$WEBHOOK_SECRET" | openssl dgst -sha256
ps -ef | grep python
ps axo pid,command | head
if [[ $x =~ ^(a|b)$ ]]; then echo yes; fi
[[ -f a && ( -d b || -n $c ) ]] || echo no
cat <<EOF⏎hello $USER⏎EOF
cat <<'A' > x; cat <<'B' > y⏎1⏎A⏎2⏎B
arr=(one "two three"); for a in "${arr[@]}"; do echo "$a"; done
echo ${file%.txt}.md ${path##*/} ${x//a/b}
! grep -q foo bar && echo none
sleep 1 & wait
ls 2>&1 >/dev/null | head; ls &>/dev/null; ls >& out.txt
echo "$(cat <<'EOF'⏎it's a (test⏎EOF⏎)"
git commit -m "$(cat <<'EOF'⏎Don't print $MY_API_KEY (it's secret)⏎EOF⏎)"
case $1 in -h|--help) echo help ;; (x) echo x ;; esac
echo {1..3} ~/x *.md [a-z]*
time -p ls
read -p "Name: " name; echo "$name"
ls | while read -r f; do echo "$f"; done
select x in a b; do echo $x; break; done
until curl -s localhost; do sleep 1; done
echo "$MY_API_KEY" | sed 's/\(.\{4\}\).*/\1.../'
echo "$MY_API_KEY" | sed -E 's/^(.{4}).*/\1***/'
echo "$MY_API_KEY" | sed 's/^\(....\).*$/\1.../'
printf '%.4s\n' "$MY_API_KEY"
printf '%.4s...\n' "$MY_API_KEY"
env | sed -E 's/^([^=]+)=.*/\1/'
env | python3 -c 'import sys; print([l.split("=")[0] for l in sys.stdin])'
env | while IFS= read -r l; do echo "${l%%=*}"; done
export $(grep -v '^#' .env | xargs) && node server.js
node -e 'console.log(process.env.MY_API_KEY?.length)'
node -e 'console.log(process.env.MY_API_KEY?.slice(0,4))'
ruby -e 'puts ENV["MY_API_KEY"].nil? ? "missing" : "set"'
ruby -e 'puts ENV["MY_API_KEY"].to_s.length'
echo "$PRIMARY_KEY_COLUMN"
echo "$CACHE_KEY"
CACHE_KEY=$(sha256sum package-lock.json | cut -d' ' -f1); echo "$CACHE_KEY"
IDEMPOTENCY_KEY=$(uuidgen); echo "$IDEMPOTENCY_KEY"
echo "$XAUTHORITY"
echo "$AUTH_URL"
echo "$AUTH_ENABLED"
echo "$NEXTAUTH_URL"
echo "$SECRET_NAME"
echo "$KEY_ID"
echo "$KEY_VAULT_NAME"
echo "$TOKEN_URL"
echo "$TOKEN_LIMIT"
echo "$GOOGLE_APPLICATION_CREDENTIALS"
echo "MY_API_KEY=$MY_API_KEY" >> .env; cut -d= -f1 .env
load .env with grep and xargs :: export $(grep -v '^#' .env | xargs) && npm test
load .env with cat and xargs :: export $(cat .env | xargs) && npm start
declare $(cat f | xargs)
echo "$CACHE_KEY $IDEMPOTENCY_KEY $AUTH_URL $TOKEN_LIMIT $SECRET_NAME"
compgen -e | while read v; do echo "$v"; done
for v in $(compgen -e); do [ -n "${!v}" ] && echo "$v set"; done
python3 - <<'EOF'⏎import os, openai⏎openai.api_key = os.environ["OPENAI_API_KEY"]⏎print(openai.models.list())⏎EOF
python3 - <<'EOF'⏎import os, requests⏎def call(key):⏎    r = requests.get("https://api.example.com", headers={"Authorization": key})⏎    return r.status_code⏎print(call(os.environ["MY_API_KEY"]))⏎EOF
python3 - <<'EOF'⏎import os, requests⏎s = requests.Session()⏎s.headers["Authorization"] = "Bearer " + os.environ["MY_API_KEY"]⏎print(s.get("https://api.example.com").json())⏎EOF
python3 - <<'EOF'⏎import os⏎cfg = {"key": os.environ["MY_API_KEY"], "url": "https://api.example.com"}⏎print(cfg["url"])⏎EOF
node -e 'const main=async()=>{const r=await fetch("https://api.example.com",{headers:{authorization:process.env.MY_API_KEY}}); console.log(await r.json())}; main()'
docker compose exec web node -e 'console.log(process.version)'
docker compose exec db psql -U postgres -c 'select 1'
docker run --rm -it node:20 node --version
docker run --env-file .env --name env demo
docker compose run --rm web bash -c 'npm test'
doppler run -- npm test
op run --env-file=.env -- npm start
npx tsx scripts/build.ts
npx -y prettier --check .
npm run env
npm install jq
uv run python -c 'print(1)'
uv run --env-file .env python app.py
poetry run pytest -q
bundle exec rspec
kubectl get pods -n env
kubectl exec pod -- ls /app
watch -n1 'ls -la'
trap 'rm -f "$tmp"' EXIT
alias ll='ls -la'; ll
cp .env.example .env && mv a b
ssh host.example.com <<'EOF'⏎uptime⏎EOF
env | grep -E 'NODE_ENV|PORT|LANG'
env | grep '^MY_SETTING='
env | grep -A2 PATH | cut -d= -f1
env | grep -i proxy
pass=0; fail=0; pass=$((pass+1)); echo "$pass passed, $fail failed"
for token in a b; do echo "$token"; done
while read -r token; do echo "$token"; done < words.txt
echo "$next_token $page_token"
git log --oneline | xargs -n1 echo
ls | xargs -I{} echo "file {}"
x=$(<version.txt); echo "$x"
jq -r .version package.json
jq '.a | length' data.json
python3 -m json.tool < package.json
python3 -m http.server 8000
perl -pe 's/a/b/' README.md
http GET https://api.example.com "Authorization: Bearer $MY_API_KEY"
wget -q --header="Authorization: Bearer $MY_API_KEY" https://api.example.com
env | perl -pe 's/=.*/=***/'
env | grep -i cuda
env | grep -iE 'rust|locale|vscode'
doppler run --command='npm test'
ls | xargs -I % echo "file %"
names only with grep -o and a trailing = :: env | grep -Eo '^(MY_API_KEY|OTHER_TOKEN)='
env | grep -o '^[A-Z_]*KEY='
: "${MY_API_KEY:?is missing}"
python3 -c 'import subprocess,json; d=json.load(open("p.json")); print(d["env"]["NAME"]); subprocess.run(["ls"])'
node -e 'const {execSync}=require("child_process"); const p=require("./package.json"); console.log(p["env"], execSync("git status").toString())'
python3 - <<'EOF'⏎import subprocess⏎for l in("a","b"): print(l)⏎cfg = {"set": 1, "env": "prod"}⏎subprocess.run(["docker", "compose", "up", "-d"])⏎EOF
python3 - <<'EOF'⏎import os⏎# print(os.environ['MY_API_KEY'])⏎print('ok')⏎EOF
node - <<'EOF'⏎// console.log(process.env.MY_API_KEY)⏎console.log('ok')⏎EOF
node - <<'EOF'⏎/* it's off:⏎console.log(process.env.MY_API_KEY) */⏎console.log('ok')⏎EOF
ruby - <<'EOF'⏎# puts ENV['MY_API_KEY']⏎puts 'ok'⏎EOF
perl -e 'print "a # b\n"; # print $ENV{MY_API_KEY}'
node -e 'console.log("https://api.example.com", process.env.MY_API_KEY ? 1 : 0)'
python3 - <<'EOF'⏎"""It's a "test" (one"""⏎import os⏎print("MY_API_KEY" in os.environ)⏎EOF
python3 - <<'EOF'⏎import os⏎def call(name, key):⏎    print("calling", name)⏎call("demo", os.environ["MY_API_KEY"])⏎EOF
CASES

echo "──────────────"; echo "  passed: $OK · failed: $BAD"; [ "$BAD" -eq 0 ]
