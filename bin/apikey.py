#!/usr/bin/env python3
"""apikey: keep secrets encrypted with dotenvx and hand them to one command at a time.

  apikey names                         list the names (decrypts nothing)
  apikey has NAME                      exit 0 if NAME exists, 1 if not (prints nothing)
  apikey run NAME [NAME...] -- CMD     run CMD with only these secrets added to its environment
  apikey get NAME                      print the value: for your own terminal and for scripts, not for agents
  apikey add [--prod] NAME             type a value (hidden) and store it encrypted
  apikey rm NAME                       remove one name
  apikey check [NAME...]               do my keys still work? (a few well-known providers; prints no values)
  apikey init [--prod]                 create the secrets file and its private key

Files, all in ~/.config/apikey unless config.json says otherwise:
  secrets.env / secrets.prod.env       dotenvx ciphertext and public key (safe to keep in a private git repo)
  private.key / prod-private.key       the private keys (never commit these)
  config.json                          optional settings, shared with the approval hook

Production secrets (every name in secrets.prod.env) are handed out only:
  - in a Claude Code session, after the human typed the approval phrase in that session (checked by the hook
    ~/.claude/hooks/apikey-approval-gate.py --check-session), and only to `run`: `get` would print the value
    into the conversation;
  - in your own terminal (stdin, stdout or stderr is a terminal and no AI tool's environment variables are set).
Other AI tools and programs without a terminal get nothing. Every use is logged by the hook.

Standard library only, Python 3.9+.
"""
import getpass
import http.client
import json
import os
import re
import shutil
import string
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NoReturn
from urllib.parse import quote

HOME = Path.home()
KEY_DIR = HOME / ".config" / "apikey"
CONFIG_FILE = KEY_DIR / "config.json"
KEY_FILE = KEY_DIR / "private.key"
PROD_KEY_FILE = KEY_DIR / "prod-private.key"
# The approval check is the hook script; not taken from an environment variable, so one variable cannot skip it
APPROVAL_GATE = HOME / ".claude" / "hooks" / "apikey-approval-gate.py"
# The same keys the hook accepts; keys starting with _ (comments) or $ ($schema) are ignored
CONFIG_KEYS = {"secrets_file", "prod_secrets_file", "approval_phrase", "approval_window_minutes",
               "kube_prod_context_pattern", "blocked_command_patterns"}
DEFAULT_APPROVAL_PHRASES = ["approve prod", "批准 prod"]
# Set when an AI tool runs the command (Claude Code is recognised by its session id, see require_prod_approval)
AI_TOOL_ENV_MARKERS = ("CLAUDECODE", "AI_AGENT", "GEMINI_CLI", "OPENCODE", "CODEX_SANDBOX", "CODEX_THREAD_ID")
# A variable line of a dotenvx file. The public key's name has a hyphen or dot in it, so it never matches.
NAME_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
INIT_PLACEHOLDER = "APIKEY_INIT_PLACEHOLDER"


def die(message) -> NoReturn:
    sys.stderr.write("apikey: " + message + "\n")
    sys.exit(2)


def load_config():
    """config.json, or {} when there is none. A file that is there but broken stops apikey: a typo in
    prod_secrets_file would otherwise hand production secrets out as everyday ones."""
    if not CONFIG_FILE.exists():
        return {}
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig"))  # a BOM (Windows PowerShell 5.1) is fine
    except (OSError, ValueError) as e:
        die(f"cannot read {CONFIG_FILE} ({e.__class__.__name__}); fix it, then run "
            f"`python3 {APPROVAL_GATE} --check-config`")
    if not isinstance(raw, dict):
        die(f"{CONFIG_FILE} is not a JSON object")
    unknown = sorted(k for k in raw if not (k in CONFIG_KEYS or k.startswith(("_", "$"))))
    if unknown:
        die(f"{CONFIG_FILE} has unknown keys: {', '.join(unknown)}")
    for key in ("secrets_file", "prod_secrets_file"):
        if key in raw and (not isinstance(raw[key], str) or not raw[key].strip() or "\x00" in raw[key]):
            die(f"{CONFIG_FILE}: {key} must be a path")
        if key in raw and Path(os.path.expanduser(raw[key])).is_dir():
            die(f"{CONFIG_FILE}: {key} is a folder; it must name the secrets file")
    return raw


# Messages and values in UTF-8 even when stdout / stderr is a pipe on Windows (cp1252 there): the approval phrase
# may be 批准 prod, a value or a path may not be ASCII. Before load_config, which can already print.
for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

CONFIG = load_config()
ENV_FILE = Path(os.path.expanduser(CONFIG.get("secrets_file") or str(KEY_DIR / "secrets.env")))
PROD_ENV_FILE = Path(os.path.expanduser(CONFIG.get("prod_secrets_file") or str(KEY_DIR / "secrets.prod.env")))


def approval_phrases():
    phrase = CONFIG.get("approval_phrase", DEFAULT_APPROVAL_PHRASES)
    phrases = [phrase] if isinstance(phrase, str) else phrase
    if not isinstance(phrases, list) or not all(isinstance(p, str) and p.strip() for p in phrases):
        return DEFAULT_APPROVAL_PHRASES
    return [" ".join(p.split()) for p in phrases]


def names_in(path):
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        die(f"cannot read {path} ({e.__class__.__name__}); `apikey init` creates it")
    found = []
    for line in text.splitlines():
        m = NAME_RE.match(line)
        if m and not m.group(1).startswith("DOTENV_PUBLIC_KEY") and m.group(1) not in found:
            found.append(m.group(1))
    return found


def everyday_names():
    return names_in(ENV_FILE)


def prod_names():
    if PROD_ENV_FILE.is_file():
        return names_in(PROD_ENV_FILE)
    if PROD_ENV_FILE.exists():
        die(f"{PROD_ENV_FILE} is there but is not a file (a folder?); the production secrets file must be a file")
    default = KEY_DIR / "secrets.prod.env"
    if CONFIG.get("prod_secrets_file") and os.path.normcase(os.path.normpath(str(PROD_ENV_FILE))) != os.path.normcase(
            os.path.normpath(str(default))):
        # Set on purpose to another path but missing: most likely a typo (`apikey init --prod` creates it)
        die(f"prod_secrets_file {PROD_ENV_FILE} does not exist (a typo? `apikey init --prod` creates it)")
    return []


def all_names():
    prod = prod_names()
    return [n for n in everyday_names() if n not in prod] + prod


def dotenvx_exe():
    # APIKEY_DOTENVX, then ~/.local/bin, then PATH: an old dotenvx from npm can come first on PATH, and it does not
    # understand -ik
    exe = os.environ.get("APIKEY_DOTENVX")
    if not exe:
        local = HOME / ".local" / "bin" / ("dotenvx.exe" if os.name == "nt" else "dotenvx")
        exe = str(local) if local.is_file() else shutil.which("dotenvx")
    if not exe:
        die("dotenvx not found (install it: https://dotenvx.com/docs/install)")
    return exe


def dotenvx_env(key_file):
    """Environment for dotenvx: the private key from its file (to dotenvx only), and no cloud or password-manager
    key lookups, so the key stays on this machine."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_PRIVATE_KEY")}
    env.update(DOTENVX_NO_ARMOR="true", DOTENVX_NO_1PASSWORD="true", DOTENVX_NO_BITWARDEN="true")
    if key_file is not None and key_file.is_file():
        env["DOTENV_PRIVATE_KEY"] = key_file.read_text(encoding="utf-8").strip()
    return env


def run_dotenvx(args, env, timeout=60):
    exe = dotenvx_exe()
    try:
        # dotenvx writes UTF-8; without encoding= Windows would decode a value with the local code page
        r = subprocess.run([exe, *args], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        # The exception text can carry the whole argument list, values included: never print it
        die(f"dotenvx did not finish ({e.__class__.__name__})")
    # dotenvx 1.x: "unknown option '-ik'" on get, "unknown command 'del'" on rm (checked with 1.71.2)
    if r.returncode != 0 and ("unknown option" in (r.stderr or "") or "unknown command" in (r.stderr or "")):
        die(f"{exe} does not know an option apikey uses: apikey needs dotenvx 2.x ({dotenvx_version(exe)} found; "
            "https://dotenvx.com/docs/install)")
    return r


def dotenvx_version(exe):
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                             timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return "unknown version"
    m = re.search(r"\d+\.\d+[\w.+-]*", out or "")
    return "version " + m.group(0) if m else "unknown version"


# ---------------------------------------------------------------- production approval

def gate_log(decision, detail):
    if APPROVAL_GATE.is_file():
        try:
            subprocess.run([sys.executable, "-I", str(APPROVAL_GATE), "--log", decision, detail],
                           capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            pass


def stream_is_console(stream):
    if not stream.isatty():
        return False
    if os.name != "nt":
        return True
    # On Windows the NUL device says isatty() too (stdin=DEVNULL): only a real console counts
    import ctypes
    import msvcrt
    mode = ctypes.c_uint32()
    try:
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except ctypes.ArgumentError:
        return False


def has_terminal():
    # Any of the three: `echo x | apikey run ...` in your own terminal has stdin as a pipe but stdout on the terminal
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            if stream is not None and stream_is_console(stream):
                return True
        except (AttributeError, ValueError, OSError, ImportError):
            continue
    return False


def terminal_source():
    """Where an "own terminal" use came from. A tmux window or ssh -t session the agent opened also looks like your
    terminal (see the README's known limits); the log at least shows which pane or machine it was."""
    parts = []
    if os.environ.get("TMUX_PANE"):
        parts.append("tmux pane " + os.environ["TMUX_PANE"])
    elif os.environ.get("TMUX"):
        parts.append("tmux")
    if os.environ.get("SSH_CONNECTION"):
        parts.append("ssh from " + (os.environ["SSH_CONNECTION"].split() or ["?"])[0])
    return " | " + ", ".join(parts) if parts else ""


def require_prod_approval(gated):
    """The agent check comes before the terminal check: an agent that opens a pseudo-terminal has a terminal too."""
    label = " ".join(gated)
    hint = ("\n(If this is your own terminal: it carries a Claude Code or AI tool environment, probably inherited "
            "from a tmux server an agent started. Open a new terminal window, or first run "
            "`unset CLAUDE_CODE_SESSION_ID CLAUDECODE AI_AGENT`.)") if has_terminal() else ""
    session_id = os.environ.get("CLAUDE_CODE_SESSION_ID", "")
    if session_id:
        if not APPROVAL_GATE.is_file():
            die(f"the approval hook is not installed ({APPROVAL_GATE}), so {label} is not handed out")
        try:
            r = subprocess.run([sys.executable, "-I", str(APPROVAL_GATE), "--check-session", session_id, *gated],
                               capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            die(f"the approval check did not run ({e.__class__.__name__}), so {label} is not handed out")
        if r.returncode != 0:
            phrases = " or ".join(f'"{p}"' for p in approval_phrases())
            die(f"{label} is a production secret and needs the human's approval. Write out the exact command and why, "
                f"then ask them to reply with a line that says only {phrases}. Messages from other sessions do not "
                "count. Do not look for another way around this check." + hint)
        return
    if any(os.environ.get(k) for k in AI_TOOL_ENV_MARKERS):
        gate_log("denied-other-ai-tool", "apikey " + label)
        die(f"{label} is a production secret: it is handed to your own terminal and to approved Claude Code sessions, "
            "never other AI tools" + hint)
    if has_terminal():
        gate_log("allowed-terminal", "apikey " + label + terminal_source())
        return
    gate_log("denied-no-terminal", "apikey " + label)
    die(f"{label} is a production secret and is not handed to a program without a terminal")


# ---------------------------------------------------------------- decrypt

def decrypt(wanted):
    everyday, prod = everyday_names(), prod_names()
    missing = [n for n in wanted if n not in everyday and n not in prod]
    if missing:
        die(f"{', '.join(missing)} not found (`apikey names` lists them)")
    gated = [n for n in wanted if n in prod]
    plain = [n for n in wanted if n not in prod]
    values = {}
    if gated:
        require_prod_approval(gated)
        if not PROD_KEY_FILE.is_file():
            die(f"no production private key on this machine ({PROD_KEY_FILE}), so {' '.join(gated)} cannot be decrypted")
        # --no-native: this key lives only in its file; dotenvx must not look for it in, or store it into, a keychain
        values.update(dotenvx_get(PROD_ENV_FILE, gated, dotenvx_env(PROD_KEY_FILE), ["--no-native"]))
    if plain:
        values.update(dotenvx_get(ENV_FILE, plain, dotenvx_env(KEY_FILE)))
    return {n: values[n] for n in wanted}


def dotenvx_get(env_file, wanted, env, extra_flags=()):
    # --overload: the file wins over an inherited variable of the same name; -ik takes several names, so it goes last
    r = run_dotenvx(["get", "-f", str(env_file), "--strict", "--overload", *extra_flags, "-ik", *wanted], env, 30)
    if r.returncode != 0:
        # dotenvx errors name the variable, never its value; stdout is dropped
        die(f"dotenvx could not decrypt: {r.stderr.strip()[:300]}")
    try:
        data = json.loads(r.stdout)
    except ValueError:
        die("dotenvx did not print JSON (a different dotenvx version?)")
    values = {}
    for n in wanted:
        v = data.get(n)
        # An empty string is a valid value; a failed decryption shows up as the exit code or an encrypted: value
        if not isinstance(v, str) or v.startswith("encrypted:"):
            die(f"{n} was not decrypted (wrong private key?)")
        values[n] = v
    return values


# ---------------------------------------------------------------- commands

def cmd_run(argv):
    if "--" not in argv:
        die("usage: apikey run NAME [NAME...] -- command [args...] (the -- is missing)")
    i = argv.index("--")
    wanted, command = argv[:i], argv[i + 1:]
    if not wanted or not command:
        die("usage: apikey run NAME [NAME...] -- command [args...]")
    # Find the command before decrypting. On Windows this also resolves .cmd shims (npx, ...), which CreateProcess
    # does not find by itself.
    exe = shutil.which(command[0])
    if not exe:
        die(f"command not found: {command[0]}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOTENV_PRIVATE_KEY")}
    env.update(decrypt(wanted))
    try:
        if os.name == "nt":
            sys.exit(subprocess.call([exe, *command[1:]], env=env))
        os.execve(exe, [command[0], *command[1:]], env)
    except OSError as e:
        die(f"could not start {command[0]} ({e.__class__.__name__})")


def cmd_get(rest):
    if len(rest) != 1:
        die("usage: apikey get NAME")
    name = rest[0]
    if os.environ.get("CLAUDE_CODE_SESSION_ID") and name in prod_names():
        # Even when approved: get prints the value into the conversation, where it stays after the window closes
        gate_log("denied-get", "apikey get " + name)
        die(f"{name} is a production secret: in a Claude Code session use `apikey run {name} -- command`, not get")
    sys.stdout.write(decrypt([name])[name])
    return 0


def cmd_add(rest):
    prod = rest[:1] == ["--prod"]
    if prod:
        rest = rest[1:]
    if len(rest) != 1 or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", rest[0]):
        die("usage: apikey add [--prod] NAME (letters, digits and _ only)")
    if not stream_is_console(sys.stdin):
        die("add only takes a value typed in a terminal (hidden), not from a pipe: an agent should not type secrets")
    name = rest[0]
    target = PROD_ENV_FILE if prod else ENV_FILE
    if not target.is_file():
        die(f"{target} does not exist; run `apikey init{' --prod' if prod else ''}` first")
    other = everyday_names() if prod else prod_names()
    if name in other:
        die(f"{name} is already in the {'everyday' if prod else 'production'} file; `apikey rm {name}` first")
    value = getpass.getpass(f"{name} value (hidden): ")
    if not value:
        die("empty value, nothing written")
    # dotenvx set takes the value as an argument (not stdin); after -- a value starting with - is not an option.
    # Only the public key in the file is needed to encrypt.
    r = run_dotenvx(["set", name, "-f", str(target), "--no-native", "--", value], dotenvx_env(None))
    if r.returncode != 0:
        die(f"dotenvx set failed: {r.stderr.strip()[:300]}")
    # dotenvx writes new values in double quotes, and then expands $X when decrypting. Ciphertext is base64 (no
    # quotes), so single quotes keep the value literal.
    text = target.read_text(encoding="utf-8")
    pattern = re.compile(r'^(\s*(?:export\s+)?' + name + r'\s*=\s*)"(encrypted:[A-Za-z0-9+/=]+)"[ \t]*$', re.M)
    text = pattern.sub(lambda m: f"{m.group(1)}'{m.group(2)}'", text)
    target.write_text(text, encoding="utf-8")
    line = next((l for l in text.splitlines() if (m := NAME_RE.match(l)) and m.group(1) == name), "")
    if not re.search(r"=\s*'encrypted:[A-Za-z0-9+/=]+'\s*$", line):
        die(f"the line for {name} is not single-quoted ciphertext: check {target} before you commit it")
    print(f"Encrypted {name} into {target}.")
    return 0


def cmd_rm(rest):
    if len(rest) != 1:
        die("usage: apikey rm NAME")
    name = rest[0]
    prod = name in prod_names()
    target, list_names = (PROD_ENV_FILE, prod_names) if prod else (ENV_FILE, everyday_names)
    before = list_names()
    if name not in before:
        die(f"{name} not found, nothing removed (`apikey names` lists them)")
    if prod:
        require_prod_approval([name])
    r = run_dotenvx(["del", name, "-f", str(target)], dotenvx_env(PROD_KEY_FILE if prod else KEY_FILE))
    if r.returncode != 0:
        die(f"dotenvx del failed: {r.stderr.strip()[:300]}")
    after = list_names()
    if name in after or len(after) != len(before) - 1:
        die(f"check after deleting failed for {name} ({len(before)} names before, {len(after)} after): "
            f"look at {target}")
    print(f"Deleted {name} ({len(after)} names left).")
    return 0


def cmd_init(rest):
    if rest not in ([], ["--prod"]):
        die("usage: apikey init [--prod]")
    prod = rest == ["--prod"]
    target, key_file = (PROD_ENV_FILE, PROD_KEY_FILE) if prod else (ENV_FILE, KEY_FILE)
    for path in (target, key_file):
        if path.exists():
            die(f"{path} already exists, nothing changed")
    target.parent.mkdir(parents=True, exist_ok=True)
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    # dotenvx creates a key pair when it first encrypts into a file. Encrypt a placeholder with the keys file in a
    # scratch folder, move the private key into its own file, then remove the placeholder and the scratch folder.
    scratch = Path(tempfile.mkdtemp(prefix="apikey-init-", dir=str(KEY_DIR)))
    try:
        keys_file = scratch / ".env.keys"
        r = run_dotenvx(["set", INIT_PLACEHOLDER, "-f", str(target), "-fk", str(keys_file), "--no-native", "--", "x"],
                        dotenvx_env(None))
        if r.returncode != 0:
            die(f"dotenvx set failed: {r.stderr.strip()[:300]}")
        keys_text = keys_file.read_text(encoding="utf-8") if keys_file.is_file() else ""
        m = re.search(r"^\s*DOTENV_PRIVATE_KEY\S*?\s*=\s*['\"]?([0-9a-fA-F]+)['\"]?\s*$", keys_text, re.M)
        if not m:
            die(f"dotenvx did not write a private key; {target} may need removing before you try again")
        fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(m.group(1) + "\n")
        lines = [l for l in target.read_text(encoding="utf-8").splitlines()
                 if not re.match(r"\s*(?:export\s+)?" + INIT_PLACEHOLDER + r"\s*=", l)]
        # The public key line may carry a comment with the scratch keys path
        lines = [re.sub(r"\s+#\s*-fk\s.*$", "", l) if l.lstrip().startswith("DOTENV_PUBLIC_KEY") else l for l in lines]
        target.write_text("\n".join(lines).rstrip("\n") + "\n", encoding="utf-8")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print(f"Created {target} and {key_file}. Keep the key file out of git; copy it to your other machines by hand.")
    return 0


# check: only free, read-only endpoints that really validate the key. {NAME} is replaced by the key's value (URL-
# escaped in the URL); each key goes only to its own provider.
def bearer(url, name):
    return url, {"Authorization": "Bearer {" + name + "}"}


PROBES = {
    "OPENAI_API_KEY": bearer("https://api.openai.com/v1/models", "OPENAI_API_KEY"),
    "ANTHROPIC_API_KEY": ("https://api.anthropic.com/v1/models",
                          {"x-api-key": "{ANTHROPIC_API_KEY}", "anthropic-version": "2023-06-01"}),
    "OPENROUTER_API_KEY": bearer("https://openrouter.ai/api/v1/key", "OPENROUTER_API_KEY"),
    "DEEPSEEK_API_KEY": bearer("https://api.deepseek.com/user/balance", "DEEPSEEK_API_KEY"),
    "TAVILY_API_KEY": bearer("https://api.tavily.com/usage", "TAVILY_API_KEY"),
}


def probe_fields(name):
    url, headers = PROBES[name]
    return {f for s in (url, *headers.values()) for _, f, _, _ in string.Formatter().parse(s) if f}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # urllib would carry the Authorization header to the new address


def http_status(url, headers, timeout=15):
    """The HTTP status code, or the exception's class name. The body is never read: some providers echo part of
    the key in their error."""
    request = urllib.request.Request(url, headers={**headers, "User-Agent": "apikey-check"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
        return e.__class__.__name__


def verdict(status):
    if isinstance(status, str):
        return "unreachable", f"({status})"
    if 200 <= status < 300:
        return "works", ""
    if status in (401, 403):
        return "BROKEN", f"(HTTP {status}: invalid, revoked or no permission)"
    if status == 402:
        return "works, unpaid", "(HTTP 402)"
    if status == 429:
        return "works, rate limited", "(HTTP 429)"
    return "unclear", f"(HTTP {status})"


def cmd_check(rest):
    known = all_names()
    missing = [n for n in rest if n not in known]
    if missing:
        die(f"{', '.join(missing)} not found (`apikey names` lists them)")
    prod = prod_names()
    targets = rest or [n for n in PROBES if n in known and n not in prod]
    testable, untestable = [], []
    for n in targets:
        lacking = sorted(probe_fields(n) - set(known)) if n in PROBES else []
        (untestable if n not in PROBES or lacking else testable).append(n)
    values = decrypt(sorted({f for n in testable for f in probe_fields(n)})) if testable else {}

    def probe(n):
        if not values[n]:
            return n, ("BROKEN", "(empty value, no request sent)")
        url, headers = PROBES[n]
        url = url.format(**{k: quote(v, safe="") for k, v in values.items()})
        headers = {k: v.format(**values) for k, v in headers.items()}
        return n, verdict(http_status(url, headers))

    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(probe, testable))
    for n, (word, detail) in rows:
        print(f"{word:<12} {n} {detail}".rstrip())
    for n in untestable:
        print(f"{'no test':<12} {n}")
    return 1 if any(word == "BROKEN" for _, (word, _) in rows) else 0


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print((__doc__ or "").strip())
        return 0
    sub, rest = argv[0], argv[1:]
    if sub == "names":
        print("\n".join(all_names()))
        return 0
    if sub == "has":
        if len(rest) != 1:
            die("usage: apikey has NAME")
        return 0 if rest[0] in all_names() else 1
    commands = {"get": cmd_get, "run": cmd_run, "add": cmd_add, "rm": cmd_rm, "check": cmd_check, "init": cmd_init}
    if sub not in commands:
        die(f"unknown command {sub} (apikey --help)")
    return commands[sub](rest)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
