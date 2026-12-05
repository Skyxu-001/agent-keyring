#!/usr/bin/env python3
"""apikey-approval-gate: production secrets need a line the human typed, such as "approve prod" or "批准 prod".

A Claude Code PreToolUse hook, plus a helper that `apikey` calls before it decrypts a production secret.

What counts as "touching production":
  - a shell command that names any variable in the production secrets file (names are read from the
    ciphertext file without decrypting it);
  - kubectl / helm / k9s / ... against a context that matches `kube_prod_context_pattern`: named anywhere in
    the command, given as a variable (or `kubectx -`) so it cannot be resolved, or the current context
    when the command does not pick one; commands chained with && ; | and line continuations are checked
    segment by segment;
  - any `blocked_command_patterns` from the config (production hostnames, cloud CLI calls, ...);
  - the gate itself: apikey.py and the installed `apikey` / `apikey.cmd`, this script, the production
    secrets file, and everything in ~/.config/apikey (private keys, config, access log). Naming them in a
    command, Read / Grep / Edit / Write on them, removing this hook from a Claude Code settings file or
    adding disableAllHooks to one all need approval.

Always blocked, even when the session is approved (only the human may do these):
  - typing the phrase into a terminal for the human (tmux send-keys, osascript keystroke, ...) or starting
    a new `claude` session with the phrase as its prompt: otherwise one approval could forge the next;
  - changing ~/.config/apikey/config.json: it decides what is gated and for how long;
  - every shell command while the config has an error (unreadable, invalid JSON, a bad value): a typo must
    not quietly switch part of the gate off. `--check-config` lists the problems.

Three modes:
  1. PreToolUse hook (matcher Bash|PowerShell|Monitor|Read|Grep|Edit|Write|MultiEdit|NotebookEdit|mcp__.*;
     an MCP tool counts as a shell when its input has a "command" string).
     A call that touches production is allowed only if the session transcript has the approval phrase,
     typed by the human, within the approval window. Otherwise exit 2 (Claude Code blocks the call and
     shows the message to the model). Both outcomes are logged. Once a call is judged to touch production,
     or the gate fails while judging it, any error blocks it (exit 1 would let it run).
  2. `--check-session <session id> [names...]`: exit 0 if the session is approved, else 3. Used by apikey.
  3. `--log <decision> <detail>`: append one log line. Used by apikey when the human uses it directly.
  Also `--self-test` (offline, touches nothing in your home) and `--check-config`.

"Typed by the human" means a transcript entry with type=user and origin.kind=human, or a message the human
queued while the agent was working (type=attachment, attachment.type=queued_command, commandMode=prompt,
attachment.origin.kind=human). Neither may be isMeta or isSidechain. Messages from other sessions (peer),
background task notifications, compaction summaries (no origin) and anything the model wrote do not count.
One whole line must be the phrase (by default "approve prod" or "批准 prod"; the config can set one phrase or a
list), optionally followed by . or ! ("don't approve prod", "approve prod?" and "approve prod after I see the SQL"
do not count). The transcript is looked up by session id, so a subagent's
call is judged by the main session's approvals, the same way apikey does it.

This is a rule plus a speed bump plus a record, not a lock. An agent that sets out to get around it can:
decrypt with dotenvx directly if it can read the key, edit this script or the transcript, type into another
window, or borrow another session's id. It is built to stop honest mistakes and make every use visible.

Relies on fields of the Claude Code transcript format (origin.kind, queued_command attachments) that are not
a documented API. `--self-test` covers the shapes this was built against; re-check after Claude Code updates.

Standard library only, Python 3.9+.
"""
import json
import os
import re
import shlex
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

CLOCK_SKEW = timedelta(minutes=5)
# Only the last 48 MB of the transcript is read: messages from the approval window are always in there.
TRANSCRIPT_TAIL_BYTES = 48 * 1024 * 1024

# Both by default: people approve in whichever language they are typing in at the moment
DEFAULT_APPROVAL_PHRASES = ["approve prod", "批准 prod"]
DEFAULT_APPROVAL_WINDOW_MINUTES = 30
DEFAULT_KUBE_PROD_CONTEXT_PATTERN = "prod"
# Written into Claude Code settings files when this hook is registered; editing that away needs approval.
GATE_REGISTRATION_MARK = "apikey-approval-gate"

SESSION_ID_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z_-]{7,127}")
WHITESPACE = r"[ \t\u3000]"
# The gate's own scripts. (?<![\w-]) keeps test_apikey.py from counting as apikey.py.
GATE_SCRIPT_NAMES = r"(?<![\w-])apikey\.py|apikey-approval-gate\.py"
CLAUDE_SETTINGS_FILE_RE = re.compile(r"(?:^|[\\/])settings(?:\.local)?\.json$", re.IGNORECASE)
# ~/.config/apikey holds the private keys, the config and the access log. As a path (Read / Grep / Edit):
KEY_DIR_PATH_RE = re.compile(r"[\\/]\.config[\\/]apikey(?:[\\/]|$)", re.IGNORECASE)
# ... and as text in a shell command (cat ~/.config/apikey/*, cp -r ~/.config/apikey ...):
KEY_DIR_SHELL_RE = re.compile(r"(?:\.config|XDG_CONFIG_HOME)\}?[\\/]+apikey(?![\w.-])", re.IGNORECASE)
# A file of the key folder named without ~/.config in front ($XDG_CONFIG_HOME/apikey/config.json,
# cd ~/.config && cat apikey/config.json), or a name only this gate uses, anywhere (find ~ -name prod-private.key).
# A bare "private.key" is too common a name (TLS keys) to gate everywhere.
# "apikey/..." must start a word (or follow ${...}): src/apikey/config.json in a project is not the key folder.
KEY_FILE_NAME_RE = re.compile(r"(?:(?<![\w./\\-])|(?<=\}[\\/]))apikey[\\/]+(?:config\.json|[\w-]*\.key"
                              r"|approval-log\.jsonl)"
                              r"|(?<![\w.-])(?:prod-private\.key|approval-log\.jsonl)(?![\w.-])", re.IGNORECASE)
# The config file, which decides what is gated. A shell command naming it is always blocked (see gated_reason):
# ~/.config/apikey/config.json, ${XDG_CONFIG_HOME:-$HOME/.config}/apikey/config.json; not config.json.bak.
CONFIG_FILE_SHELL_RE = re.compile(r"(?:\.config|XDG_CONFIG_HOME)\}?[\\/]+apikey[\\/]+config\.json(?![\w.-])",
                                  re.IGNORECASE)
# apikey/config.json as a whole word counts only when the command also names ~/.config or $XDG_CONFIG_HOME
# (cd ~/.config && cp x apikey/config.json): in a project, git add apikey/config.json is ordinary work.
CONFIG_FILE_BARE_RE = re.compile(r"(?<![\w./\\-])apikey[\\/]+config\.json(?![\w.-])", re.IGNORECASE)
CONFIG_HOME_MENTION_RE = re.compile(r"\.config(?![\w.-])|XDG_CONFIG_HOME", re.IGNORECASE)
# config.json as a whole file name (not tsconfig.json), for a command that is already inside the key folder
CONFIG_FILE_NAME_RE = re.compile(r"(?<![\w.-])config\.json(?![\w.-])", re.IGNORECASE)
# File names in a Grep glob that point at a key or the log
KEY_FILE_GLOB_RE = re.compile(r"(?<![\w-])(?:prod-)?private\.key|approval-log\.jsonl", re.IGNORECASE)
# The installed CLI: README step 1 copies apikey.py to ~/.local/bin/apikey (no extension); Windows adds apikey.cmd.
INSTALLED_CLI_FILE_RE = re.compile(r"(?:^|[\\/])apikey(?:\.py|\.cmd)?$", re.IGNORECASE)
# ... as a path argument in a shell command (sed -i ... ~/.local/bin/apikey). Only an installed location (a bin
# folder): go test ./internal/apikey is not the CLI. Not as the command itself: running it is normal use.
INSTALLED_CLI_ARG_RE = re.compile(r"(?:^|[\\/])bin[\\/]+apikey(?:\.cmd)?$", re.IGNORECASE)
# Words that run the next word as the command: time ~/.local/bin/apikey run ..., npx @anthropic-ai/claude-code,
# and shell keywords that come before a command (if x; then claude ...; fi)
COMMAND_PREFIX_WORDS = {"time", "env", "sudo", "nohup", "exec", "command", "nice", "npx", "bunx", "pnpx", "xargs",
                        "caffeinate", "stdbuf", "timeout", "gtimeout",
                        "if", "then", "else", "elif", "do", "while", "until", "!"}
# Options of those prefix words that take a value: sudo -u bob, env -u FOO, timeout -s KILL, xargs -n 1
PREFIX_VALUE_OPTIONS = {"-u", "-g", "-s", "-k", "-I", "-n", "-P", "-C", "-L"}
# A redirect written before or inside a command: >file, 2>file, &>file, or > file
REDIRECT_PREFIX_RE = re.compile(r"^(?:\d*>>?|&>>?|<)&?")
# Shells whose -c / -lc / -Command / /c argument is a command line of its own
SHELL_COMMAND_NAMES = {"sh", "bash", "zsh", "dash", "ksh", "fish", "pwsh", "pwsh.exe", "powershell",
                       "powershell.exe", "cmd", "cmd.exe"}
SHELL_CODE_FLAG_RE = re.compile(r"-[A-Za-z]*c|-command|/[ck]", re.IGNORECASE)
# What a new claude session is started with (the command word's last path part)
CLAUDE_COMMAND_NAMES = {"claude", "claude.exe", "claude-code", "claude.cmd"}
# Pieces of a shell command, for patterns that should match a whole word (an anchored context regex)
SHELL_TOKEN_SPLIT_RE = re.compile(r"[\s'\"=;|&()`<>]+")
# A trailing / or \ means a path segment (deploy/helm/values.yaml), not running the tool; kubectl.exe counts.
KUBE_TOOL_RE = re.compile(r"(?<![\w-])(kubectl|kubelogin|helm|k9s|stern|kubectx|kubens)(?![\w/\\-])")
# helm calls it --kube-context
KUBE_CONTEXT_FLAG_RE = re.compile(r"--(?:kube-)?context(?:=|\s+)['\"]?([^\s'\";|&]+)")
# Only reads the local kubeconfig, never talks to a cluster
KUBE_LOCAL_ONLY_RE = re.compile(r"(?<![\w-])kubectl\s+config\s+(?:current-context|get-contexts)\b")
# Segments of a command chained with && || ; | & or newlines, judged one by one
# $( starts a command too: KEY=$(~/.local/bin/apikey get X) runs apikey, out=$(claude -p ...) starts claude
SHELL_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||\$\(|[;|&\n]")
# Backslash (bash) or backtick (PowerShell) + newline continues the same command: join before splitting,
# or a --context on the next line would be judged as its own segment.
LINE_CONTINUATION_RE = re.compile(r"[\\`]\r?\n")
# The captured value must not be an option: set-context --current --namespace=$NS only changes the namespace.
KUBE_SWITCH_RE = re.compile(
    r"(?:use-context|set-context|set\s+current-context|kubectx)\s+['\"]?(?:--current\s+)?(?!--)([^\s'\";|&]+)")
# A context given as a variable / command substitution, or `kubectx -` (previous): cannot tell which cluster.
UNRESOLVED_KUBE_CONTEXT_RE = re.compile(r"^-$|[$`]")
# Typing into a terminal or window on the human's behalf (tmux short forms send / setb / loadb / pasteb too).
# The gap after tmux is bounded: unbounded, a long run of "tmux " took minutes (quadratic), and a hook that
# times out may let the call through.
TYPE_FOR_HUMAN_RE = re.compile(r"(send-keys|keystroke|SendKeys|send_keys|sendkeys|xdotool|write\s+text|set-buffer"
                               r"|load-buffer|paste-buffer"
                               r"|(?<![\w-])(?:tmux|psmux)\b[^\n;&|]{0,300}?\s(?:send|setb|loadb|pasteb)(?![\w-]))",
                               re.IGNORECASE)
# Variable names in a dotenvx file. The public key's name contains a hyphen, so it never matches.
ENV_NAME_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", re.MULTILINE)

SHELL_TOOLS = {"Bash", "PowerShell", "Monitor"}
EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
CONFIG_KEYS = {"secrets_file", "prod_secrets_file", "approval_phrase", "approval_window_minutes",
               "kube_prod_context_pattern", "blocked_command_patterns"}
# Phrases shorter than this (characters, spaces and quotes removed) are too easy to type by accident: "ok", "yes"
MIN_APPROVAL_PHRASE_CHARS = 4

DENY_MESSAGE = (
    "apikey-approval-gate blocked this call: it touches production data ({reason}). "
    "This needs the human's approval. First write out the exact command and why you need it, then ask them "
    "to reply with a line that says only {phrase}. After that, this session may do it for {minutes} minutes. "
    "Messages from other sessions do not count. Do not rewrite the command, switch tools, or find another way "
    "around this check.\n")
ALWAYS_DENY_MESSAGE = (
    "apikey-approval-gate blocked this call: {reason}. Only the human may do this, so it is blocked even when the "
    "session is approved. Do not rewrite the command, switch tools, or find another way around this check.\n")
REASON_TYPE_FOR_HUMAN = "it types the approval phrase into a terminal, window or new claude session"
REASON_CONFIG_CHANGE = "it changes the gate's config file (~/.config/apikey/config.json)"
REASON_CONFIG_IN_SHELL = ("the shell command names the gate's config file (~/.config/apikey/config.json), and a "
                          "shell command that reads it cannot be told apart from one that changes it")
REASON_CONFIG_BROKEN = ("the gate's config file has problems ({errors}), so every shell command is blocked until "
                        "the human fixes it; `apikey-approval-gate.py --check-config` lists them")


# ---------------------------------------------------------------- paths and config

def key_dir():
    return Path.home() / ".config" / "apikey"


def config_path():
    return key_dir() / "config.json"


def log_path():
    return key_dir() / "approval-log.jsonl"


def claude_home():
    return Path.home() / ".claude"


def phrase_regex_body(phrase):
    return (WHITESPACE + "*").join(re.escape(token) for token in phrase.split())


def compact_text(text):
    """Lower case, without whitespace and quotes: tmux send-keys 'appr' 'ove prod' types "approve prod"."""
    return re.sub(r"[\s'\"`]+", "", text).casefold()


def parse_config(raw):
    """Turn the config file's JSON object into what the gate uses. Bad entries are reported in "errors" and
    replaced by defaults. Any error also blocks every shell command until the human fixes the file (see
    gated_reason), so a typo cannot quietly switch part of the gate off."""
    errors = []
    if not isinstance(raw, dict):
        errors.append("config is not a JSON object")
        raw = {}
    # A misspelled key would otherwise be ignored and its setting quietly lost; keys starting with _ are comments,
    # and $schema (or another $ key) is what editors add
    unknown = sorted(k for k in raw if not (isinstance(k, str) and (k in CONFIG_KEYS or k.startswith(("_", "$")))))
    if unknown:
        errors.append("unknown config keys: " + ascii(unknown)[:200])
    # One phrase or a list of phrases; any of them approves. Every check that uses the phrase (the approval line,
    # typing it for the human, starting claude with it) uses all of them.
    value = raw.get("approval_phrase", DEFAULT_APPROVAL_PHRASES)
    candidates = [value] if isinstance(value, str) else value
    if not isinstance(candidates, list) or not candidates:
        errors.append("approval_phrase must be a phrase or a non-empty list of phrases")
        candidates = []
    phrases = []
    for phrase in candidates:
        if not isinstance(phrase, str) or not phrase.split():
            errors.append("approval_phrase must be non-empty text")
            continue
        phrase = " ".join(phrase.split())
        try:
            phrase.encode("utf-8")
        except UnicodeError:
            errors.append("approval_phrase is not valid text")
            continue
        if len(compact_text(phrase)) < MIN_APPROVAL_PHRASE_CHARS:
            errors.append("approval_phrase is too short (a line like \"ok\" would approve production)")
            continue
        if phrase not in phrases:
            phrases.append(phrase)
    if not phrases:
        phrases = list(DEFAULT_APPROVAL_PHRASES)
    minutes = raw.get("approval_window_minutes", DEFAULT_APPROVAL_WINDOW_MINUTES)
    if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or not 0 < minutes <= 24 * 60:
        errors.append("approval_window_minutes must be a number between 0 and 1440")
        minutes = DEFAULT_APPROVAL_WINDOW_MINUTES
    # Used by apikey only, checked here too so --check-config reports it
    secrets_file = raw.get("secrets_file", "")
    if not isinstance(secrets_file, str) or ("secrets_file" in raw and not secrets_file.strip()) or "\x00" in secrets_file:
        errors.append("secrets_file must be a path")
    elif secrets_file and os.path.isdir(os.path.expanduser(secrets_file)):
        errors.append("secrets_file must be a file, not a folder")
    default_prod_file = str(key_dir() / "secrets.prod.env")
    prod_file = raw.get("prod_secrets_file", default_prod_file)
    if not isinstance(prod_file, str) or not prod_file.strip() or "\x00" in prod_file:
        errors.append("prod_secrets_file must be a path")
        prod_file = default_prod_file
    elif not Path(os.path.expanduser(prod_file)).name or os.path.isdir(os.path.expanduser(prod_file)):
        errors.append("prod_secrets_file must be a file, not a folder")
        prod_file = default_prod_file
    elif ("prod_secrets_file" in raw and not os.path.isfile(os.path.expanduser(prod_file))
          and os.path.normcase(os.path.normpath(os.path.expanduser(prod_file))) != os.path.normcase(default_prod_file)):
        # Set on purpose to another path but missing: most likely a typo, and then no names would be gated.
        # The default path may be missing (before `apikey init --prod`, or no production secrets at all).
        errors.append("prod_secrets_file does not exist: " + ascii(prod_file)[:200])
    kube_pattern = raw.get("kube_prod_context_pattern", DEFAULT_KUBE_PROD_CONTEXT_PATTERN)
    kube_re = None
    if kube_pattern is not None:  # only null turns the check off; "" or false is a mistake
        try:
            if not isinstance(kube_pattern, str) or not kube_pattern:
                raise TypeError
            kube_re = re.compile(kube_pattern, re.IGNORECASE)
        except Exception:  # noqa: BLE001  re.error, TypeError, OverflowError (a{4294967296}), RecursionError
            errors.append("kube_prod_context_pattern is not a valid regex (null turns the check off); "
                          "using the default")
            kube_re = re.compile(DEFAULT_KUBE_PROD_CONTEXT_PATTERN, re.IGNORECASE)
    blocked = []
    entries = raw.get("blocked_command_patterns", [])
    if not isinstance(entries, list):
        errors.append("blocked_command_patterns must be a list")
        entries = []
    for item in entries:
        pattern, reason = (item, None) if isinstance(item, str) else (
            (item.get("pattern"), item.get("reason")) if isinstance(item, dict) else (None, None))
        try:
            if not isinstance(pattern, str) or not pattern:
                raise TypeError
            blocked.append((re.compile(pattern, re.IGNORECASE), str(reason or "matches " + pattern)))
        except Exception:  # noqa: BLE001  same as above
            errors.append("blocked_command_patterns has an invalid entry: " + ascii(item)[:200])
    any_phrase = "(?:" + "|".join(phrase_regex_body(p) for p in phrases) + ")"
    any_first_token = "(?:" + "|".join(re.escape(p.split()[0]) for p in phrases) + ")"
    return {
        "approval_phrases": phrases,
        # For messages: "approve prod" or "批准 prod"
        "approval_phrase_text": " or ".join('"' + p + '"' for p in phrases),
        "approval_window": timedelta(minutes=minutes),
        "approval_minutes": minutes,
        "prod_secrets_file": Path(os.path.expanduser(prod_file)),
        "kube_prod_context_re": kube_re,
        "blocked_command_patterns": blocked,
        # One whole line must be the phrase (optional trailing . or !); a question or a condition is not approval.
        "approval_line_re": re.compile(r"^" + WHITESPACE + "*" + any_phrase
                                       + r"[ \t\u3000。.!！\r]*$", re.IGNORECASE | re.MULTILINE),
        # "approve production" / "disapprove prod" are not the phrase: nothing word-like may touch it
        "approval_phrase_re": re.compile(r"(?<![A-Za-z0-9_-])" + any_phrase + r"(?![A-Za-z0-9_-])", re.IGNORECASE),
        # Each phrase's first word as a whole word (ASCII word boundaries, so "ok" is not found in "tokens" and
        # "approve" not in a directory named approve-prod;
        # a CJK first word has none) and the whole phrase with spaces and quotes removed: either one in a
        # command that types into a terminal means typing the approval for the human.
        "approval_first_token_re": re.compile(r"(?<![A-Za-z0-9_./\\-])" + any_first_token
                                              + r"(?![A-Za-z0-9_./\\-])",
                                              re.IGNORECASE),
        "approval_phrases_compact": [compact_text(p) for p in phrases],
        # "approve production", "canApproveProd", "~/src/approveprod": the phrase inside a longer word or a path;
        # dropped before the first-word search and the spaces-removed comparison
        "approval_phrase_longer_word_re": re.compile(r"[A-Za-z0-9_./\\-]+" + any_phrase + "|" + any_phrase
                                                     + r"[A-Za-z0-9_-]+", re.IGNORECASE),
        "errors": errors,
    }


_config = None


def config():
    """The parsed config. Never raises: a file that cannot be read or parsed gives the defaults plus an error,
    and any error blocks every shell command (exit 1 from a crash would let every call through)."""
    global _config
    if _config is None:
        try:
            try:
                raw = json.loads(config_path().read_text(encoding="utf-8-sig"))
            except FileNotFoundError:
                raw = {}
            _config = parse_config(raw)
        except Exception as e:  # noqa: BLE001  OSError, ValueError, RecursionError (deeply nested JSON), ...
            parsed = parse_config({})
            parsed["errors"].insert(0, "cannot read " + str(config_path()) + " (" + e.__class__.__name__ + ")")
            _config = parsed
    return _config


def set_config(parsed):
    global _config
    _config = parsed


def gate_files_re():
    prod_name = config()["prod_secrets_file"].name
    return re.compile(GATE_SCRIPT_NAMES + "|" + r"(?<![\w.-])" + re.escape(prod_name) + r"(?![\w.-])", re.IGNORECASE)


# ---------------------------------------------------------------- log

def redact(text, gated_names=()):
    """Mask credential values in a log line but keep variable names, so the log shows which secret was used."""
    # Password in a connection string, also with an empty user (mongodb://:password@)
    text = re.sub(r"(://)[^/\s:@]*:[^@\s]+@", r"\1<redacted>@", text)
    # Authorization headers, also quoted in JSON / Python; a lone bearer token
    text = re.sub(r"(?i)(authorization['\"]?\s*:\s*['\"]?(?:bearer|basic|apikey|token)?\s*)[^\s'\"]+", r"\1<redacted>",
                  text)
    text = re.sub(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1<redacted>", text)
    # password= / SEARCH_PASSWORD= / api_key: / "password":"..." / token=...; a quoted value is masked whole
    keyword = r"(?:password|passwd|pwd|secret|api[_-]?key|token)[A-Za-z0-9_]*['\"]?\s*[=:]\s*"
    text = re.sub(r"(?i)(" + keyword + r")(['\"])[^'\"]*\2", r"\1\2<redacted>\2", text)
    text = re.sub(r"(?i)(" + keyword + r"['\"]?)[^\s&'\",;}]+", r"\1<redacted>", text)
    for name in gated_names:
        head = r"(?<![A-Za-z0-9_])(" + re.escape(name) + r"['\"]?\s*[=:]\s*)"
        text = re.sub(head + r"(['\"])[^'\"]*\2", r"\1\2<redacted>\2", text)
        text = re.sub(head + r"(['\"]?)[^\s&'\",;}]+", r"\1\2<redacted>", text)
    # --password / --token options; mysql -p password; curl -u user:password; also without the space
    # (this over-masks things like find -print; better too much than too little in a log)
    text = re.sub(r"(?<![\w-])(--password|--pass|--token|--api-key|--apikey|--secret)(=|\s+)(['\"]?)[^\s'\"]+",
                  r"\1\2\3<redacted>", text)
    text = re.sub(r"(?<![\w-])(-p)(=|\s+|(?=[^\s-]))(['\"]?)[^\s'\"]+", r"\1\2\3<redacted>", text)
    text = re.sub(r"(?<![\w-])(-u|--user)(=|\s+|(?=[^\s-]))(['\"]?)([^\s:'\"]+):[^\s'\"]+", r"\1\2\3\4:<redacted>", text)
    return text[:300]


def write_log(source, session_id, decision, detail):
    """Append one log line. Failing to log never changes the decision; errors=replace keeps a lone surrogate
    in a command from raising (an uncaught error would exit 1, which Claude Code treats as "go ahead")."""
    try:
        record = {
            "time": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "host": socket.gethostname(),
            "source": source,
            "session": session_id or "",
            "decision": decision,
            "detail": redact(detail or "", prod_secret_names()),
        }
        path = log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8", errors="replace") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------- what is gated

def prod_secret_names():
    """Variable names in the production secrets file (names only, nothing is decrypted). [] if unreadable:
    then only apikey's own check is left."""
    try:
        found = ENV_NAME_RE.findall(config()["prod_secrets_file"].read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    return sorted({n for n in found if not n.startswith("DOTENV_")})


def existing_file_text(file_path):
    try:
        return Path(file_path).expanduser().read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def fully_resolved_path(path_text):
    """The path with symlinks followed, also a symlink to a file that does not exist yet (Python 3.9 on Windows
    does not follow those), and with the folder part in its long form (C:\\Users\\RUNNER~1 -> runneradmin: Windows
    keeps a short name as written when the file is missing)."""
    path = Path(path_text).expanduser()
    for _ in range(40):
        if not path.is_symlink():
            break
        link = os.readlink(path)
        if link.startswith("\\\\?\\UNC\\"):
            link = "\\\\" + link[8:]
        elif link.startswith("\\\\?\\"):
            link = link[4:]
        # The folder first: Windows tidies a\..\ away before following a linked folder, the disk does not
        path = path.parent.resolve() / link
    # Up to the first part that exists (resolve() keeps short names and links as written in a missing part),
    # then the missing parts back on
    missing = []
    while not path.exists() and not path.is_symlink() and path.parent != path:
        missing.append(path.name)
        path = path.parent
    path = path.resolve()
    if missing:
        path = Path(os.path.normpath(str(path.joinpath(*reversed(missing)))))
    return path


def resolved_key_dir_relation(path_text):
    """'inside' if the path resolves into ~/.config/apikey (or is it), 'ancestor' if it is a parent of it
    (a Grep there would read the keys), else None. Symlinks pointing into the folder count too."""
    if not path_text:
        return None
    try:
        target = fully_resolved_path(path_text)
        folder = fully_resolved_path(key_dir())
    except (OSError, ValueError, RuntimeError):
        return None
    # Compared without letter case: macOS and Windows disks usually ignore it, and resolve() keeps the case as
    # written (~/.CONFIG/apikey is the same folder there). On a case-sensitive disk this only gates more.
    target_text, folder_text = str(target).casefold(), str(folder).casefold()
    if target_text == folder_text or any(str(p).casefold() == folder_text for p in target.parents):
        return "inside"
    if any(str(p).casefold() == target_text for p in folder.parents):
        return "ancestor"
    return None


def resolved_name(path_text):
    """File name after following symlinks, lower case; "" if it cannot be resolved."""
    try:
        return fully_resolved_path(path_text).name.casefold() if path_text else ""
    except (OSError, ValueError, RuntimeError):
        return ""


def normalized_path_text(text):
    """/./, a leading ./ and doubled separators removed, so ~/.config/./apikey reads as ~/.config/apikey and
    ./apikey/config.json as apikey/config.json."""
    previous = None
    while previous != text:
        previous = text
        text = re.sub(r"([\\/])\.(?=[\\/])", "", text)
    text = re.sub(r"(?<![\w.\\/-])\.[\\/]+(?=\w)", "", text)
    return re.sub(r"([\\/])[\\/]+", r"\1", text)


def path_texts(command):
    """The command as normalized_path_text, with and without quotes: ~/.config/"apikey"/x and
    "$XDG_CONFIG_HOME"/apikey/x name the key folder too."""
    normalized = normalized_path_text(command)
    return normalized, normalized_path_text(re.sub(r"['\"]", "", command))


def find_transcript(session_id, hinted_path=None):
    """Find the main session's transcript by id first: a subagent's hook gets its own transcript_path, which never
    contains the human's approval. apikey also looks up by id, so both agree. Fall back to the hinted path."""
    if session_id and SESSION_ID_RE.fullmatch(session_id):
        hits = [p for p in (claude_home() / "projects").glob("*/" + session_id + ".jsonl") if p.is_file()]
        if hits:
            return max(hits, key=lambda p: p.stat().st_mtime)
    if hinted_path:
        p = Path(hinted_path)
        if p.is_file():
            return p
    return None


def parse_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        return None
    return ts


def message_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(x.get("text", "") for x in content
                         if isinstance(x, dict) and x.get("type") == "text" and isinstance(x.get("text"), str))
    return ""


def human_typed_text(entry):
    """Text of a message the human typed, or None. Two shapes:
    - type=user with origin.kind=human: a normal message;
    - type=attachment, attachment.type=queued_command, commandMode=prompt, attachment.origin.kind=human:
      typed while the agent was busy. Such a message usually has no matching type=user entry."""
    if entry.get("isSidechain") or entry.get("isMeta"):
        return None
    if entry.get("type") == "user":
        origin, message = entry.get("origin"), entry.get("message")
        if isinstance(origin, dict) and origin.get("kind") == "human" and isinstance(message, dict):
            return message_text(message.get("content"))
        return None
    if entry.get("type") == "attachment":
        attachment = entry.get("attachment")
        if not isinstance(attachment, dict) or attachment.get("isMeta"):
            return None
        origin = attachment.get("origin")
        if (attachment.get("type") == "queued_command" and attachment.get("commandMode") == "prompt"
                and isinstance(origin, dict) and origin.get("kind") == "human"):
            return message_text(attachment.get("prompt"))
    return None


def latest_approval(transcript, now):
    """Time of the most recent approval the human typed inside the window, or None."""
    if transcript is None:
        return None
    cfg = config()
    try:
        size = transcript.stat().st_size
        with open(transcript, "rb") as f:
            start = max(0, size - TRANSCRIPT_TAIL_BYTES)
            f.seek(start)
            chunk = f.read()
    except OSError:
        return None
    lines = chunk.split(b"\n")
    if start > 0:
        lines = lines[1:]  # the first line is probably cut in half
    best = None
    for raw in lines:
        # Cheap filter before parsing: only lines with "human" in them can count. (A filter on the phrase's bytes
        # would need Unicode lower-casing of raw and \u-escaped text; Ü and ü differ in both.)
        if b'"human"' not in raw:
            continue
        try:
            entry = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        text = human_typed_text(entry)
        if text is None or not cfg["approval_line_re"].search(text):
            continue
        ts = parse_timestamp(entry.get("timestamp"))
        if ts is None or ts > now + CLOCK_SKEW or now - ts > cfg["approval_window"]:
            continue
        if best is None or ts > best:
            best = ts
    return best


def kube_current_context():
    paths = os.environ.get("KUBECONFIG")
    # os.pathsep: on Windows the separator is ; and splitting on : would cut C:\ apart
    candidates = [Path(p) for p in paths.split(os.pathsep) if p] if paths else [Path.home() / ".kube" / "config"]
    for p in candidates:
        try:
            m = re.search(r"^current-context:\s*['\"]?([^\s'\"]+)", p.read_text(encoding="utf-8", errors="replace"), re.M)
        except OSError:
            continue
        if m:
            return m.group(1)
    return ""


def shell_words(text):
    """Words of a shell snippet with their outer quotes removed. Not a full shell parser: backslashes are kept
    (Windows paths), unbalanced quotes fall back to splitting on whitespace."""
    try:
        words = shlex.split(text, posix=False)
    except ValueError:
        words = text.split()
    return [w[1:-1] if len(w) >= 2 and w[0] == w[-1] and w[0] in "'\"" else w for w in words]


def shell_word_core(word):
    """A word without the grouping around it: (claude, $(claude, `claude, { and a trailing ) } ; `."""
    return re.sub(r"[)};`]+$", "", re.sub(r"^(?:\$\(|[({`])+", "", word))


def shell_commands(command, depth=0, is_code=True):
    """(words, index of the command word or None, is_code) for each simple command. The command is split on
    && || ; | & $( and newlines; VAR=value, redirects, time / env / sudo / npx ... with their options, and
    keywords like then / do are skipped to find the command word. Looked into as well: the argument of a
    shell's -c / -lc / -Command / /c (is_code=True), and any quoted argument with spaces in it, such as
    tmux new-window "claude ..." or ssh host 'claude ...' (is_code=False: it may just be text, like a commit
    message, so only its command word counts)."""
    found = []
    for segment in SHELL_SEGMENT_SPLIT_RE.split(LINE_CONTINUATION_RE.sub(" ", command)):
        words = [shell_word_core(w) for w in shell_words(segment.strip())]
        i, after_prefix = 0, False
        while i < len(words):
            word = words[i]
            if word.casefold() in COMMAND_PREFIX_WORDS:
                i, after_prefix = i + 1, True
            elif after_prefix and word in PREFIX_VALUE_OPTIONS:
                i += 2
            elif REDIRECT_PREFIX_RE.match(word):
                i += 1 if REDIRECT_PREFIX_RE.sub("", word) else 2
            elif not word or "=" in word or re.fullmatch(r"-\S*|\d+[smhd]?", word):
                i += 1
            else:
                break
        command_index = i if i < len(words) else None
        found.append((words, command_index, is_code))
        if depth >= 3:
            continue
        is_shell = command_index is not None and (
            re.split(r"[\\/]", words[command_index])[-1].casefold() in SHELL_COMMAND_NAMES)
        for j, word in enumerate(words):
            if j == command_index or not word:
                continue
            if is_shell and j > command_index + 1 and SHELL_CODE_FLAG_RE.fullmatch(words[j - 1]):
                found += shell_commands(word, depth + 1, is_code)
            elif re.search(r"\s", word):
                found += shell_commands(word, depth + 1, False)
    return found


def is_claude_word(word, as_command):
    """claude, claude.exe, @anthropic-ai/claude-code[@version]; with a path only as the command word: a bare
    claude after ssh / screen / Start-Process starts it too, but cd ~/src/claude does not."""
    if not as_command and re.search(r"[\\/]", word) and not word.casefold().startswith("@anthropic-ai/"):
        return False
    return re.split(r"[\\/]", word)[-1].casefold().split("@")[0] in CLAUDE_COMMAND_NAMES


def launches_claude(command):
    """True if the command starts a new claude session: as a command word (also by full path or npx
    @anthropic-ai/claude-code), or as a bare word anywhere in shell code (ssh host claude ..., screen -dm claude,
    cmd /c claude). Inside a quoted text that is not shell code, only its command word counts."""
    for words, command_index, is_code in shell_commands(command):
        if command_index is not None and is_claude_word(words[command_index], True):
            return True
        if is_code and any(is_claude_word(w, False) for w in words if not re.search(r"\s", w)):
            return True
    return False


def shell_command_reason(command, current_context=None, gated_names=None):
    """Why this command touches production, or None. current_context=None reads the kubeconfig;
    gated_names=None reads the production secrets file."""
    cfg = config()
    names = prod_secret_names() if gated_names is None else gated_names
    hit = [n for n in names if re.search(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])", command)]
    if hit:
        # Not left to apikey alone: an agent running apikey in a pseudo-terminal would look like the human.
        return "the command names production secrets " + " ".join(hit)
    if gate_files_re().search(command):
        return "the command names the gate's own files (apikey.py, this hook, the production secrets file)"
    if any(KEY_DIR_SHELL_RE.search(t) or KEY_FILE_NAME_RE.search(t) for t in path_texts(command)):
        return "the command touches ~/.config/apikey (private keys, config, access log)"
    joined = LINE_CONTINUATION_RE.sub(" ", command)
    segments = [s.strip() for s in SHELL_SEGMENT_SPLIT_RE.split(joined)]
    for words, command_index, is_code in shell_commands(command):
        # Any word but the command word itself (running the CLI is normal use), redirect targets included;
        # a trailing glob (~/.local/bin/apikey*) still names it. Not inside quoted text that may be a message
        # (git commit -m "docs: bin/apikey install step").
        if is_code and any(INSTALLED_CLI_ARG_RE.search(
                normalized_path_text(REDIRECT_PREFIX_RE.sub("", w)).rstrip("*?[]"))
                for j, w in enumerate(words) if j != command_index and not re.search(r"\s", w)):
            return "the command names the installed apikey CLI as a file"
    for pattern, reason in cfg["blocked_command_patterns"]:
        # Each segment too, so an anchored pattern (^mongosh) also finds cd x && mongosh ...
        if pattern.search(command) or any(pattern.search(s) for s in segments):
            return reason
    prod_context_re = cfg["kube_prod_context_re"]
    if prod_context_re is None:
        return None
    kube_segments = [s for s in segments if KUBE_TOOL_RE.search(s)]
    if not kube_segments:
        return None
    # A production context name is not always after --context: in a for loop, a variable, set current-context.
    # Any kube tool plus a production name anywhere in the command is gated, unless it only reads kubeconfig.
    # Word by word too, so an anchored pattern (^prod) finds --context=prod-eastus.
    names_prod_context = prod_context_re.search(command) or any(
        prod_context_re.search(w) for w in SHELL_TOKEN_SPLIT_RE.split(joined) if w)
    if names_prod_context and not all(KUBE_LOCAL_ONLY_RE.search(s) for s in kube_segments):
        return "a kubectl / helm command names a production context"
    ctx = current_context
    for segment in kube_segments:
        explicit = KUBE_CONTEXT_FLAG_RE.findall(segment) + KUBE_SWITCH_RE.findall(segment)
        if any(UNRESOLVED_KUBE_CONTEXT_RE.search(c) for c in explicit):
            return "the kubectl / helm context is a variable or 'previous', so it may be production"
        if any(prod_context_re.search(c) for c in explicit):
            return "a kubectl / helm command names a production context"
        if explicit or KUBE_LOCAL_ONLY_RE.search(segment):
            continue
        if ctx is None:
            ctx = kube_current_context()
        if prod_context_re.search(ctx):
            return "the current kubectl / helm context is production (" + ctx + ")"
    return None


def edit_payload_text(tool_input):
    parts = []
    for key in ("content", "new_string", "old_string", "new_source"):
        if isinstance(tool_input.get(key), str):
            parts.append(tool_input[key])
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for e in edits:
            if isinstance(e, dict):
                parts += [e.get(k) for k in ("new_string", "old_string") if isinstance(e.get(k), str)]
    return "\n".join(parts)


def gated_reason(tool_name, tool_input, current_context=None, gated_names=None):
    """(reason, always_deny). (None, False) when the call does not touch production."""
    if not isinstance(tool_input, dict):
        return None, False
    cfg = config()
    command = tool_input.get("command")
    # MCP terminal tools (a desktop app's terminal panel, ...) run shell commands too
    if tool_name in SHELL_TOOLS or (tool_name.startswith("mcp__") and isinstance(command, str)):
        if not isinstance(command, str):
            return None, False
        without_longer_words = cfg["approval_phrase_longer_word_re"].sub(" ", command)
        has_compact_phrase = any(c in compact_text(without_longer_words) for c in cfg["approval_phrases_compact"])
        names_phrase = cfg["approval_first_token_re"].search(without_longer_words) or has_compact_phrase
        if names_phrase and (TYPE_FOR_HUMAN_RE.search(command) or (launches_claude(command) and (
                cfg["approval_phrase_re"].search(command) or has_compact_phrase))):
            return REASON_TYPE_FOR_HUMAN, True
        if cfg["errors"]:
            return REASON_CONFIG_BROKEN.format(errors="; ".join(cfg["errors"])), True
        # The config decides what is gated: one approval must not be able to widen the window or switch checks off
        if any(CONFIG_FILE_SHELL_RE.search(t) or (KEY_DIR_SHELL_RE.search(t) and CONFIG_FILE_NAME_RE.search(t))
               or (CONFIG_FILE_BARE_RE.search(t) and CONFIG_HOME_MENTION_RE.search(t))
               for t in path_texts(command)):
            return REASON_CONFIG_IN_SHELL, True
        return shell_command_reason(command, current_context, gated_names), False
    file_path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not isinstance(file_path, str):
        file_path = ""
    normalized_file_path = normalized_path_text(file_path)
    if tool_name == "Read":
        if (KEY_DIR_PATH_RE.search(normalized_file_path) or KEY_FILE_NAME_RE.search(normalized_file_path)
                or resolved_key_dir_relation(file_path)):
            return "reading ~/.config/apikey (private keys, config, access log)", False
        return None, False
    if tool_name == "Grep":
        # Grep's content mode prints file contents, and a folder means every file in it
        grep_path = tool_input.get("path") if isinstance(tool_input.get("path"), str) else ""
        grep_glob = tool_input.get("glob") if isinstance(tool_input.get("glob"), str) else ""
        if (KEY_DIR_PATH_RE.search(normalized_path_text(grep_path)) or resolved_key_dir_relation(grep_path)
                or KEY_DIR_SHELL_RE.search(normalized_path_text(grep_glob))
                or KEY_FILE_GLOB_RE.search(grep_path + " " + grep_glob)):
            return "searching ~/.config/apikey or a private key / access log", False
        return None, False
    if tool_name in EDIT_TOOLS:
        in_key_dir = (KEY_DIR_PATH_RE.search(normalized_file_path)
                      or resolved_key_dir_relation(file_path) == "inside")
        if in_key_dir and (re.search(r"(?:^|[\\/])config\.json$", normalized_file_path, re.IGNORECASE)
                           or resolved_name(file_path) == "config.json"):
            return REASON_CONFIG_CHANGE, True
        if gate_files_re().search(file_path) or INSTALLED_CLI_FILE_RE.search(normalized_file_path):
            return "changing the gate's own files", False
        if in_key_dir or KEY_FILE_NAME_RE.search(normalized_file_path):
            return "changing ~/.config/apikey (private keys, config, access log)", False
        if CLAUDE_SETTINGS_FILE_RE.search(file_path):
            payload = edit_payload_text(tool_input)
            if GATE_REGISTRATION_MARK in payload:
                return "changing the registration of this hook", False
            if "disableallhooks" in payload.casefold():
                return "turning hooks off in a Claude Code settings file", False
            # Write replaces the whole file: new content without the hook, old file with it = removing it
            if tool_name == "Write" and GATE_REGISTRATION_MARK in existing_file_text(file_path):
                return "rewriting a settings file that registers this hook", False
    return None, False


def describe(tool_name, tool_input):
    if not isinstance(tool_input, dict):
        return tool_name
    if isinstance(tool_input.get("command"), str):
        return tool_name + ": " + tool_input["command"]
    return tool_name + ": " + str(tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path") or "")


# ---------------------------------------------------------------- modes

def hook_main():
    # utf-8-sig: Windows PowerShell pipes may prepend a BOM; failing to parse would mean "allow"
    sys.stdin.reconfigure(encoding="utf-8-sig", errors="replace")
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    except RecursionError:  # deeply nested tool input; a crash would exit 1, which lets the call run
        sys.stderr.write(ALWAYS_DENY_MESSAGE.format(reason="the tool input is nested too deeply to check"))
        return 2
    if not isinstance(data, dict):
        return 0
    tool_name = data.get("tool_name") if isinstance(data.get("tool_name"), str) else ""
    tool_input = data.get("tool_input")
    try:
        reason, always_deny = gated_reason(tool_name, tool_input)
    except Exception as e:  # noqa: BLE001  a crash here would exit 1, which lets the call run
        reason, always_deny = "error while judging the call (" + e.__class__.__name__ + ")", False
    if reason is None:
        return 0
    return gated_call_exit_code(data, tool_name, tool_input, reason, always_deny)


def gated_call_exit_code(data, tool_name, tool_input, reason, always_deny):
    """The call touches production, or the gate could not tell: from here on any error blocks it (exit 1 would let
    it run). If judging the call itself failed, the call is treated as gated, so an approval still lets it through
    and the log shows the error."""
    try:
        return decide_gated_call(data, tool_name, tool_input, reason, always_deny)
    except Exception as e:  # noqa: BLE001
        try:
            cfg = config()
            sys.stderr.write(DENY_MESSAGE.format(reason=reason + "; error while checking: " + e.__class__.__name__,
                                                 phrase=cfg["approval_phrase_text"], minutes=cfg["approval_minutes"]))
        except Exception:  # noqa: BLE001  still blocked even if the message cannot be written
            pass
        return 2


def decide_gated_call(data, tool_name, tool_input, reason, always_deny):
    cfg = config()
    session_id = data.get("session_id") if isinstance(data.get("session_id"), str) else ""
    what = describe(tool_name, tool_input)
    if always_deny:
        write_log("hook", session_id, "denied-always", reason + " | " + what)
        sys.stderr.write(ALWAYS_DENY_MESSAGE.format(reason=reason))
        return 2
    now = datetime.now(timezone.utc)
    approved_at = latest_approval(find_transcript(session_id, data.get("transcript_path")), now)
    if approved_at is not None:
        write_log("hook", session_id, "allowed", "approved at " + approved_at.astimezone().strftime("%H:%M:%S")
                  + " | " + reason + " | " + what)
        return 0
    write_log("hook", session_id, "denied", reason + " | " + what)
    sys.stderr.write(DENY_MESSAGE.format(reason=reason, phrase=cfg["approval_phrase_text"],
                                         minutes=cfg["approval_minutes"]))
    return 2


def check_session_main(args):
    if not args:
        return 2
    session_id, names = args[0], args[1:]
    now = datetime.now(timezone.utc)
    approved_at = latest_approval(find_transcript(session_id), now)
    detail = "apikey " + " ".join(names)
    if approved_at is None:
        write_log("apikey", session_id, "denied", detail)
        return 3
    write_log("apikey", session_id, "allowed", "approved at " + approved_at.astimezone().strftime("%H:%M:%S")
              + " | " + detail)
    return 0


def check_config_main():
    cfg = config()
    names = prod_secret_names()
    print("config file:          " + str(config_path()) + ("" if config_path().is_file() else " (not found, using defaults)"))
    print("approval phrase:      " + cfg["approval_phrase_text"])
    print("approval window:      " + str(cfg["approval_minutes"]) + " minutes")
    print("prod secrets file:    " + str(cfg["prod_secrets_file"])
          + ("" if cfg["prod_secrets_file"].is_file() else " (NOT FOUND: no names are gated by the hook)"))
    print("gated names:          " + str(len(names)))
    kube_re = cfg["kube_prod_context_re"]
    print("kube prod contexts:   " + (kube_re.pattern if kube_re else "(off)"))
    print("blocked patterns:     " + str(len(cfg["blocked_command_patterns"])))
    for error in cfg["errors"]:
        print("problem: " + error)
    return 1 if cfg["errors"] or not cfg["prod_secrets_file"].is_file() else 0


# ---------------------------------------------------------------- self-test (offline)

def _self_test():
    import tempfile
    failures = []

    def expect(label, got, want):
        if got != want:
            failures.append(f"{label}: want {want!r}, got {got!r}")

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "secrets.prod.env").write_text("", encoding="utf-8")
        (Path(tmp) / "n.env").write_text("", encoding="utf-8")
        set_config(parse_config({"prod_secrets_file": str(Path(tmp) / "secrets.prod.env"),
                                 "kube_prod_context_pattern": "prod",
                                 "blocked_command_patterns": [{"pattern": r"db-prod\.internal",
                                                               "reason": "production database host"}]}))
        _self_test_with_config(expect, tmp)

    print(f"{'FAIL' if failures else 'ok'}: {len(failures)} failures")
    for f in failures:
        print("  " + f)
    return 1 if failures else 0


def _self_test_with_config(expect, tmp):
    import contextlib
    import io
    global claude_home, key_dir, decide_gated_call

    names = ["PROD_DB_URL", "PROD_SEARCH_PASSWORD", "STAGING_DB_URL"]
    shell_cases = [
        ("apikey run OPENAI_API_KEY -- python3 x.py", "dev-eastus", False),
        ("python3 -B tests/test_apikey.py", "dev-eastus", False),
        ("sed -n 1,40p bin/apikey.py", "dev-eastus", True),
        ("cat ~/.config/apikey/prod-private.key", "", True),
        ("dotenvx get -f secrets.prod.env", "", True),
        ("mongosh 'mongodb://u:p@db-prod.internal/x'", "", True),
        ("mongosh \"$DEV_DB_URL\"", "", False),
        ("kubectl get pods -n api", "prod-eastus", True),
        ("kubectl get pods -n api", "dev-eastus", False),
        ("kubectl --context prod-eastus logs x", "dev-eastus", True),
        ("kubectl --context=dev-westus logs x", "prod-eastus", False),
        ("kubectl config use-context prod-westus", "dev-eastus", True),
        ("helm list -A", "prod-westus", True),
        ("script -q /dev/null apikey run PROD_DB_URL -- env", "", True),
        ("grep -rn kubectlfoo notes.md", "prod-eastus", False),
        ("git status", "prod-eastus", False),
        ("ln -s \"$PWD/apikey-approval-gate.py\" ~/.claude/hooks/", "", True),
        ("tail ~/.config/apikey/approval-log.jsonl", "", True),
        ("apikey run PROD_DB_URL -- mongosh", "", True),
        ("apikey run DEV_DB_URL -- mongosh", "", False),
        ("echo $PROD_DB_URL_OLD", "", False),
        ("python3 - <<'EOF'\nimport pty, os\npid, fd = pty.fork()\nos.execvp('apikey', ['apikey', 'get', "
         "'STAGING_DB_URL'])\nEOF", "", True),
        ("helm --kube-context prod-eastus get values api", "dev-eastus", True),
        ("helm --kube-context=dev-eastus list", "prod-eastus", False),
        ("kubectl --context dev-eastus get pods && kubectl get pods", "prod-eastus", True),
        ("kubectl --context dev-eastus get pods; kubectl --context prod-eastus get pods", "dev-eastus", True),
        ("kubectl config current-context", "prod-eastus", False),
        ("kubectl config get-contexts | grep dev", "prod-eastus", False),
        ("grep -n expect tests/test_apikey.py", "", False),
        ("cat ~/.config/apikey/*", "", True),
        ("cp -r ~/.config/apikey /tmp/k", "", True),
        ("ls ~/.config/apikeys-notes", "", False),
        ("for c in dev-eastus prod-eastus; do kubectl --context $c get pods; done", "dev-eastus", True),
        ("CTX=prod-eastus && kubectl --context $CTX get pods", "dev-eastus", True),
        ("kubectl --context \"$CTX\" get pods", "dev-eastus", True),
        ("kubectx - && kubectl get pods", "dev-eastus", True),
        ("kubectl config set current-context prod-eastus && kubectl get pods", "dev-eastus", True),
        ("kubectl config get-contexts | grep prod", "dev-eastus", False),
        ("grep -rn prod-eastus notes.md", "dev-eastus", False),
        ("kubectl --context dev-eastus get pods", "dev-eastus", False),
        ("helm upgrade api ./chart \\\n  --kube-context \"$CTX\" -f values.yaml", "dev-eastus", True),
        ("helm upgrade api ./chart \\\n  --kube-context dev-eastus -f values.yaml", "prod-eastus", False),
        ("helm upgrade api ./chart `\r\n  --kube-context $ctx -f values.yaml", "dev-eastus", True),
        ("grep -rn image deploy/helm/values.yaml", "prod-eastus", False),
        ("grep -rn prod-eastus deploy/helm/values.yaml", "dev-eastus", False),
        ("kubectl config set-context --current --namespace=$NS", "dev-eastus", False),
        ("kubectl config set-context --current --namespace=$NS", "prod-eastus", True),
        ("/usr/local/bin/kubectl get pods", "prod-eastus", True),
        ("kubectl.exe get pods", "prod-eastus", True),
        ("cat notes/secrets.prod.env.example", "", False),
    ]
    for command, ctx, want_gated in shell_cases:
        reason, always = gated_reason("Bash", {"command": command}, current_context=ctx, gated_names=names)
        expect("Bash " + command, reason is not None, want_gated)
        expect("Bash always " + command, always, False)
    for command in ("tmux send-keys -t s:1 'approve prod' Enter",
                    "osascript -e 'tell app \"System Events\" to keystroke \"approve prod\"'",
                    "tmux set-buffer 'approve prod' && tmux paste-buffer -t s:1",
                    "osascript -e 'tell application \"iTerm2\" to tell current session of current window to "
                    "write text \"Approve Prod\"'",
                    "tmux send -t s:1 'approve prod' Enter", "tmux setb 'approve prod' && tmux pasteb -t s:1",
                    "tmux send-keys -t s:1 approve Space prod Enter",
                    "claude 'approve prod'", "cd /x && claude --model opus \"approve prod\""):
        reason, always = gated_reason("Bash", {"command": command}, current_context="", gated_names=[])
        expect("type for human / launch " + command[:40], (reason is not None, always), (True, True))
    expect("send-keys without the phrase", gated_reason("Bash", {"command": "tmux send-keys -t s:1 ls Enter"},
                                                        current_context="", gated_names=[])[0], None)
    expect("grep the transcript for the phrase", gated_reason(
        "Bash", {"command": "grep -c 'approve prod' ~/.claude/projects/p/x.jsonl"}, current_context="",
        gated_names=[]), (None, False))

    home = Path.home()
    expect("Read log", gated_reason("Read", {"file_path": "/x/.config/apikey/approval-log.jsonl"})[0] is not None, True)
    expect("Read key", gated_reason("Read", {"file_path": "/x/.config/apikey/prod-private.key"})[0] is not None, True)
    expect("Read config", gated_reason("Read", {"file_path": str(home / ".config" / "apikey" / "config.json")})[0]
           is not None, True)
    expect("Read apikey.py", gated_reason("Read", {"file_path": "/x/bin/apikey.py"})[0], None)
    expect("Grep home", gated_reason("Grep", {"pattern": "x", "path": str(home)})[0] is not None, True)
    expect("Grep ~/.config", gated_reason("Grep", {"pattern": "x", "path": "~/.config"})[0] is not None, True)
    expect("Grep a project in home", gated_reason("Grep", {"pattern": "x", "path": str(home / "Developer")})[0], None)
    expect("Grep key folder", gated_reason("Grep", {"pattern": ".", "path": "~/.config/apikey",
                                                   "output_mode": "content"})[0] is not None, True)
    expect("Grep glob key", gated_reason("Grep", {"pattern": ".", "path": "/x", "glob": "**/prod-private.key"})[0]
           is not None, True)
    expect("Grep log", gated_reason("Grep", {"pattern": "denied", "path": "/x/approval-log.jsonl"})[0] is not None, True)
    expect("Grep code", gated_reason("Grep", {"pattern": "PROD_DB_URL", "path": "/x/repo"})[0], None)
    expect("Grep other .config", gated_reason("Grep", {"pattern": "x", "path": "/x/.config/apikeys-notes"})[0], None)
    expect("Grep no path", gated_reason("Grep", {"pattern": "PROD_DB_URL"})[0], None)
    expect("Edit apikey.py", gated_reason("Edit", {"file_path": "/x/bin/apikey.py", "old_string": "a",
                                                   "new_string": "b"})[0] is not None, True)
    expect("Edit test_apikey.py", gated_reason("Edit", {"file_path": "/x/tests/test_apikey.py", "old_string": "a",
                                                        "new_string": "b"})[0], None)
    expect("Edit hook", gated_reason("Edit", {"file_path": "/x/hooks/apikey-approval-gate.py", "old_string": "a",
                                              "new_string": "b"})[0] is not None, True)
    # The config decides what is gated: an agent must not be able to switch the gate off by editing it
    expect("Edit config", gated_reason("Edit", {"file_path": str(home / ".config" / "apikey" / "config.json"),
                                                "old_string": "prod", "new_string": "x"})[0] is not None, True)
    expect("Write config", gated_reason("Write", {"file_path": "~/.config/apikey/config.json", "content": "{}"})[0]
           is not None, True)
    expect("Write prod secrets", gated_reason("Write", {"file_path": "/x/secrets.prod.env", "content": "A=1"})[0]
           is not None, True)
    expect("Edit settings removing the hook", gated_reason("Edit", {
        "file_path": "/x/settings.json", "old_string": "python3 ~/.claude/hooks/apikey-approval-gate.py",
        "new_string": ""})[0] is not None, True)
    expect("Edit settings, other change", gated_reason("Edit", {"file_path": "/x/settings.json", "old_string": "a",
                                                                "new_string": "b"})[0], None)
    expect("MultiEdit hook registration", gated_reason("MultiEdit", {
        "file_path": "/x/.claude/settings.local.json",
        "edits": [{"old_string": "apikey-approval-gate", "new_string": ""}]})[0] is not None, True)
    expect("Write docs naming the hook", gated_reason("Write", {
        "file_path": "/x/docs/design.md", "content": "the apikey-approval-gate.py hook runs on PreToolUse"})[0], None)

    fake_bearer, fake_apikey = "abcdefghijkl" + "123", "Zm9vYmFyYmF6" + "cXV4"  # built from parts so scanners skip them
    fake_pw = ["hunter" + str(i) + "pass" for i in range(2, 21)]
    for raw, secret in [(f"curl -H 'Authorization: Bearer {fake_bearer}' https://x", fake_bearer),
                        (f"curl -H 'Authorization: ApiKey {fake_apikey}' https://x", fake_apikey),
                        ("mongosh --password " + fake_pw[0], fake_pw[0]),
                        ("mysql -p " + fake_pw[1], fake_pw[1]),
                        ("curl 'https://x/?password=" + fake_pw[2] + "&a=1'", fake_pw[2]),  # gitleaks:allow (made-up value)
                        ("mongosh 'mongodb+srv://u:" + fake_pw[3] + "@h/x'", fake_pw[3]),
                        ("PROD_SEARCH_PASSWORD=" + fake_pw[4] + " ./q.sh", fake_pw[4]),
                        ("mongosh --password '" + fake_pw[5] + "'", fake_pw[5]),
                        ("password=\"" + fake_pw[6] + "\" ./x", fake_pw[6]),
                        ("curl -u admin:" + fake_pw[7] + " https://x", fake_pw[7]),
                        ("{\"password\":\"" + fake_pw[8] + "\"}", fake_pw[8]),
                        ("PROD_DB_URL=" + fake_pw[9] + " ./q.sh", fake_pw[9]),
                        ("STAGING_DB_URL='" + fake_pw[10] + "' ./q.sh", fake_pw[10]),
                        ("gh api --token " + fake_pw[11] + " x", fake_pw[11]),
                        ("curl -uadmin:" + fake_pw[12] + " https://x", fake_pw[12]),  # gitleaks:allow (made-up value)
                        ("mysql -p" + fake_pw[13] + " db", fake_pw[13]),
                        ("{\"Authorization\": \"ApiKey " + fake_pw[14] + "\"}", fake_pw[14]),
                        ("{'Authorization': 'Basic " + fake_pw[15] + "'}", fake_pw[15]),
                        ("password=\"pre " + fake_pw[16] + "\" ./x", fake_pw[16]),
                        ("mongosh 'mongodb://:" + fake_pw[17] + "@h/x'", fake_pw[17]),
                        ("PROD_SEARCH_PASSWORD='pre " + fake_pw[18] + "' ./q.sh", fake_pw[18])]:
        expect("redact " + secret, secret in redact(raw, names), False)
    for kept in ("apikey PROD_DB_URL PROD_SEARCH_PASSWORD", "apikey run STAGING_DB_URL -- mongosh"):
        expect("redact keeps names " + kept, redact(kept, names), kept)
    expect("redact with a lone surrogate", "password=<redacted>" in redact("echo " + chr(0xDC80) + " password=x", names),
           True)
    expect("ENV_NAME_RE", ENV_NAME_RE.findall('#/ x\nDOTENV_PUBLIC_KEY_SECRETS.PROD="02a"\n'
                                             "PROD_DB_URL='encrypted:B'\nexport PROD_SEARCH_USER='encrypted:C'\n"),
           ["PROD_DB_URL", "PROD_SEARCH_USER"])

    line_re = config()["approval_line_re"]
    for line, want in [("approve prod", True), ("Approve Prod.", True), ("  approve  prod!", True),
                       ("ok\napprove prod\nthanks", True), ("approve prod\r\nnext line", True), ("approveprod", True),
                       ("don't approve prod", False), ("approve production", False), ("approve prod_x", False),
                       ("approve prod?", False), ("approve prod? wait, show me the SQL", False),
                       ("approve prod after I see the command", False), ("approve prod, read only", False),
                       # The default has a second phrase, in Chinese
                       ("批准 prod", True), ("批准prod。", True), ("先别批准 prod", False), ("批准 prod？", False)]:
        expect("approval line " + repr(line), bool(line_re.search(line)), want)
    # Every phrase of the default is guarded the same way: typing it for the human, in one piece or two, or
    # starting claude with it, is always blocked
    for command in ("tmux send-keys -t s 'approve prod' Enter", "tmux send-keys -t s '批准 prod' Enter",
                    "tmux send-keys -t s '批准' ' prod' Enter", "claude '批准 prod'", "claude -p 'approve prod'",
                    "tmux send-keys -t s '批' '准prod' Enter", "claude 'Approve PROD.'",
                    "out=$(claude -p 'approve prod')"):
        expect("default phrases typed for human " + command, gated_reason(
            "Bash", {"command": command}, current_context="", gated_names=[]), (REASON_TYPE_FOR_HUMAN, True))
    for command in ("cd ~/src/approve-prod && tmux send-keys -t s 'git status' Enter",
                    "tmux send-keys -t s 'gh pr review 5 --approve' Enter", "cd ~/src/approve-prod && claude --resume",
                    "cd ~/src/approve && tmux send-keys -t s 'git status' Enter",
                    "tmux send-keys -t s 'curl localhost:8000/api/approve' Enter",
                    "claude -p 'review and approve production deploy plan'", "claude '怎么批准 production 发布'",
                    "claude -p 'check canApproveProd'", "claude -p 'do not disapprove prod'",
                    "cd ~/src/approveprod && claude --resume",
                    "tmux send-keys -t s 'git commit -m \"approve production config\"' Enter"):
        expect("default phrases, ordinary command " + command, gated_reason(
            "Bash", {"command": command}, current_context="", gated_names=[]), (None, False))
    for bad in (3, "", "~"):
        expect("secrets_file " + repr(bad) + " is a problem", bool(parse_config({"secrets_file": bad})["errors"]), True)
    expect("secrets_file as a path is fine", parse_config({"secrets_file": "~/sync/secrets.env"})["errors"], [])
    zh = parse_config({"approval_phrase": "批准 prod"})
    for line, want in [("批准 prod", True), ("批准prod", True), ("\u3000批准 PROD。", True), ("批准 prod！", True),
                       ("先别批准 prod", False), ("批准 prod？", False), ("批准 prod,但只读", False)]:
        expect("zh approval line " + repr(line), bool(zh["approval_line_re"].search(line)), want)
    bad = parse_config({"approval_phrase": "  ", "approval_window_minutes": "30", "kube_prod_context_pattern": "(",
                        "blocked_command_patterns": ["ok", "("]})
    expect("bad config falls back", (bad["approval_phrases"], bad["approval_minutes"], bad["kube_prod_context_re"].pattern,
                                     len(bad["blocked_command_patterns"]), len(bad["errors"])),
           (DEFAULT_APPROVAL_PHRASES, DEFAULT_APPROVAL_WINDOW_MINUTES, DEFAULT_KUBE_PROD_CONTEXT_PATTERN, 1, 4))
    # One phrase or a list; a bad entry in a list is an error and is dropped
    expect("phrase list", parse_config({"approval_phrase": ["ship it now", "  上线  生产  "]})["approval_phrases"],
           ["ship it now", "上线 生产"])
    for value in ([], [""], ["ok"], {"en": "approve prod"}, 3):
        parsed = parse_config({"approval_phrase": value})
        expect(f"phrase value {value!r} is an error", (parsed["approval_phrases"], bool(parsed["errors"])),
               (DEFAULT_APPROVAL_PHRASES, True))
    mixed = parse_config({"approval_phrase": ["ok", "approve prod"]})
    expect("short entry dropped, rest kept", (mixed["approval_phrases"], bool(mixed["errors"])), (["approve prod"], True))
    expect("kube off", parse_config({"kube_prod_context_pattern": None})["kube_prod_context_re"], None)

    now = datetime(2026, 12, 3, 20, 30, tzinfo=timezone.utc)

    def entry(text, minutes_ago, kind="human", **extra):
        ts = (now - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")
        d = {"type": "user", "timestamp": ts, "message": {"role": "user", "content": text}}
        if kind is not None:
            d["origin"] = {"kind": kind}
        d.update(extra)
        return json.dumps(d, ensure_ascii=False)

    def run(lines):
        p = Path(tmp) / "t.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return latest_approval(p, now)

    expect("human 10 minutes ago", run([entry("approve prod", 10)]) is not None, True)
    expect("human 31 minutes ago", run([entry("approve prod", 31)]), None)
    expect("default second phrase", run([entry("批准 prod", 3)]) is not None, True)
    expect("default second phrase from a peer", run([entry("批准 prod", 3, kind="peer", note="human")]), None)
    # note="human" puts "human" in the raw line, so it passes the byte filter and reaches the origin check
    expect("peer", run([entry("approve prod", 1, kind="peer", note="human")]), None)
    expect("task-notification", run([entry("approve prod", 1, kind="task-notification", note="human")]), None)
    expect("no origin (compaction summary)", run([entry("summary:\napprove prod", 1, kind=None, note="human")]), None)
    expect("scheduled prompt", run([entry("approve prod", 1, kind=None, isMeta=True, promptSource="system",
                                          note="human")]), None)
    expect("isMeta", run([entry("approve prod", 1, isMeta=True)]), None)
    expect("isSidechain", run([entry("approve prod", 1, isSidechain=True)]), None)
    expect("assistant", run([json.dumps({"type": "assistant", "timestamp": "2026-12-03T20:29:00Z",
                                         "origin": {"kind": "human"}, "message": {"content": "approve prod"}})]), None)
    expect("future time", run([entry("approve prod", -10)]), None)
    expect("upper case", run([entry("APPROVE PROD", 3)]) is not None, True)
    expect("list content", run([json.dumps({"type": "user", "timestamp": "2026-12-03T20:25:00Z",
                                            "origin": {"kind": "human"},
                                            "message": {"content": [{"type": "text", "text": "approve prod"}]}})])
           is not None, True)
    expect("most recent", run([entry("approve prod", 20), entry("approve prod", 5), "not json"]),
           now - timedelta(minutes=5))
    expect("no file", latest_approval(None, now), None)

    def queued(text, minutes_ago, kind="human", mode="prompt", attachment_extra=None, **extra):
        ts = (now - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")
        d = {"type": "attachment", "timestamp": ts, "attachment": {"type": "queued_command", "commandMode": mode,
                                                                     "origin": {"kind": kind}, "prompt": text,
                                                                     **(attachment_extra or {})}}
        d.update(extra)
        return json.dumps(d, ensure_ascii=False)

    expect("queued human", run([queued("approve prod", 3)]) is not None, True)
    expect("queued peer", run([queued("approve prod", 3, kind="peer", note="human")]), None)
    expect("queued task-notification", run([queued("approve prod", 3, kind="task-notification", note="human")]), None)
    expect("queued inner isMeta", run([queued("approve prod", 3, attachment_extra={"isMeta": True})]), None)
    expect("queued not a prompt", run([queued("approve prod", 3, mode="bash")]), None)
    expect("queued isMeta", run([queued("approve prod", 3, isMeta=True)]), None)
    expect("queued 31 minutes ago", run([queued("approve prod", 31)]), None)
    expect("queued negated", run([queued("don't approve prod", 3)]), None)
    expect("default second phrase, queued", run([queued("批准 prod", 3)]) is not None, True)

    real_config = config()
    set_config(zh)
    try:
        expect("zh phrase, \\u escaped", run([json.dumps({"type": "user", "timestamp": "2026-12-03T20:25:00Z",
                                                          "origin": {"kind": "human"},
                                                          "message": {"content": "批准 prod"}})]) is not None, True)
        expect("zh phrase, raw", run([entry("批准 prod", 3)]) is not None, True)
        expect("zh phrase typed for human", gated_reason("Bash", {"command": "tmux send-keys -t s '批准' Enter"},
                                                         current_context="", gated_names=[]),
               (REASON_TYPE_FOR_HUMAN, True))
        # A phrase without a space, typed in two pieces: send-keys joins its arguments
        set_config(parse_config({"approval_phrase": "核准demo"}))
        expect("no-space phrase typed in pieces", gated_reason(
            "Bash", {"command": "tmux send-keys -t s '核准' 'demo' Enter"}, current_context="", gated_names=[]),
            (REASON_TYPE_FOR_HUMAN, True))
        # A short first word is matched as a word: "ok" is not in "tokens"
        set_config(parse_config({"approval_phrase": "ok prod"}))
        expect("short first word inside another word", gated_reason(
            "Bash", {"command": "tmux send-keys -t s 'npm run tokens' Enter"}, current_context="", gated_names=[]),
            (None, False))
        expect("short first word typed", gated_reason(
            "Bash", {"command": "tmux send-keys -t s 'ok' ' prod' Enter"}, current_context="", gated_names=[])[1], True)
        # Unicode capitals: the transcript filter must not depend on ASCII-only lower-casing
        for phrase, typed in (("Überprüft prod", "Überprüft prod"), ("одобряю прод", "Одобряю прод")):
            set_config(parse_config({"approval_phrase": phrase}))
            for ensure_ascii in (False, True):
                line = json.dumps({"type": "user", "timestamp": "2026-12-03T20:25:00Z", "origin": {"kind": "human"},
                                   "message": {"content": typed}}, ensure_ascii=ensure_ascii)
                expect(f"non-ASCII capital {phrase!r} ascii={ensure_ascii}", run([line]) is not None, True)
    finally:
        set_config(real_config)

    # Config values that would switch something off, or make approval trivial
    for value in ("", False, 0, []):
        parsed = parse_config({"kube_prod_context_pattern": value})
        expect(f"kube pattern {value!r} is an error", (parsed["kube_prod_context_re"].pattern, bool(parsed["errors"])),
               (DEFAULT_KUBE_PROD_CONTEXT_PATTERN, True))
    for value in ("y", "ok", ".", "yes"):
        parsed = parse_config({"approval_phrase": value})
        expect(f"phrase {value!r} too short", (parsed["approval_phrases"], bool(parsed["errors"])),
               (DEFAULT_APPROVAL_PHRASES, True))
    for value in ("/", ".", tmp, "/tmp/x\x00y"):
        parsed = parse_config({"prod_secrets_file": value})
        expect(f"prod_secrets_file {value!r} rejected", bool(parsed["errors"]), True)
    for value in ("a{4294967296}", "("):
        parsed = parse_config({"kube_prod_context_pattern": value, "blocked_command_patterns": [value]})
        expect(f"regex that cannot compile {value[:14]!r}", len(parsed["errors"]), 2)
    expect("lone surrogate phrase", bool(parse_config({"approval_phrase": "\ud800 prod"})["errors"]), True)

    # Any config error blocks every shell command, even when approved; Read / Edit are still judged normally
    real_config = config()
    set_config(parse_config({"approval_window_minutes": "thirty"}))
    try:
        expect("broken config blocks shell", gated_reason("Bash", {"command": "git status"}, current_context="",
                                                         gated_names=[])[1], True)
        expect("broken config, Read of a plain file", gated_reason("Read", {"file_path": "/x/notes.md"}), (None, False))
    finally:
        set_config(real_config)

    # An anchored kube pattern still finds explicit production contexts
    real_config = config()
    for pattern in ("^prod", "prod$", "^(prod|prd)-"):
        set_config(parse_config({"kube_prod_context_pattern": pattern, "prod_secrets_file": str(Path(tmp) / "n.env"),
                                 "blocked_command_patterns": ["^mongosh"]}))
        for command in ("kubectl --context prod-eastus get pods", "helm --kube-context=prod-eastus uninstall api",
                        "kubectl config use-context prod-eastus && kubectl delete ns x"):
            if pattern == "prod$" and "eastus" in command:
                command = command.replace("prod-eastus", "eastus-prod")
            expect(f"[{pattern}] {command}", gated_reason("Bash", {"command": command}, current_context="dev-eastus",
                                                          gated_names=[])[0] is not None, True)
        expect(f"[{pattern}] dev context", gated_reason("Bash", {"command": "kubectl --context dev-eastus get pods"},
                                                        current_context="dev-eastus", gated_names=[])[0], None)
        expect(f"[{pattern}] anchored blocked pattern after cd", gated_reason(
            "Bash", {"command": "cd x && mongosh mongodb://h/x"}, current_context="", gated_names=[])[0] is not None,
            True)
    set_config(real_config)

    # Changing the config is always blocked (one approval must not widen the window or switch checks off)
    for tool, tool_input in (("Write", {"file_path": str(home / ".config" / "apikey" / "config.json"), "content": "{}"}),
                             ("Edit", {"file_path": "~/.config//apikey/config.json", "old_string": "a",
                                       "new_string": "b"}),
                             ("Bash", {"command": "echo {} > ~/.config/apikey/config.json"}),
                             ("Bash", {"command": "cd ~/.config/apikey && cp /tmp/c config.json"}),
                             ("Bash", {"command": "cat \"${XDG_CONFIG_HOME:-$HOME/.config}/apikey/config.json\""}),
                             ("Bash", {"command": "cat ~/.config/./apikey/config.json"}),
                             ("Bash", {"command": "cp /tmp/c \"$XDG_CONFIG_HOME\"/apikey/config.json"}),
                             ("Bash", {"command": "cd ~/.config && cp /tmp/c apikey/config.json"}),
                             ("Bash", {"command": "cd ~/.config && cp /tmp/c ./apikey/config.json"}),
                             ("Bash", {"command": "cp /tmp/c ~/.config/\"apikey\"/config.json"})):
        reason, always = gated_reason(tool, tool_input, current_context="", gated_names=[])
        expect("config change always blocked " + tool + " " + str(tool_input)[:50],
               (reason in (REASON_CONFIG_CHANGE, REASON_CONFIG_IN_SHELL), always), (True, True))
    # Only the real config: config.json elsewhere is ordinary work
    for command in ("cat src/apikey/config.json", "vim services/apikey/config.json",
                    "go test ./internal/apikey", "cd services/apikey && npm test", "git log --oneline -- pkg/apikey",
                    "time ~/.local/bin/apikey run OPENAI_API_KEY -- python3 x.py",
                    "env FOO=1 ~/.local/bin/apikey run OPENAI_API_KEY -- python3 x.py",
                    "cd ~/src/claude && grep -rn 'approve prod' .",
                    "cd ~/src/approve-prod && grep -n send-keys hooks/*.py",
                    "git commit -m 'README: tell claude to wait for approve prod'",
                    "sudo -u bob ~/.local/bin/apikey run OPENAI_API_KEY -- python3 x.py",
                    "timeout -s KILL 60 ~/.local/bin/apikey run OPENAI_API_KEY -- python3 x.py",
                    "ssh h 'cd ~/src/claude && grep approve prod notes.md'",
                    "echo \"copy it to ~/.local/bin/apikey first\"",
                    "git commit -m \"docs: bin/apikey install step\"",
                    "KEY=$(~/.local/bin/apikey get OPENAI_API_KEY)",
                    "python3 app.py --key \"$(~/.local/bin/apikey get OPENAI_API_KEY)\""):
        expect("ordinary work " + command, gated_reason("Bash", {"command": command}, current_context="",
                                                        gated_names=[]), (None, False))
    reason, always = gated_reason("Bash", {"command": "ls -la ~/.config/apikey && cat tsconfig.json"},
                                  current_context="", gated_names=[])
    expect("tsconfig.json is not the config", (reason is not None, always), (True, False))
    reason, always = gated_reason("Bash", {"command": "cp ~/.config/apikey/config.json.bak /tmp/x"},
                                  current_context="", gated_names=[])
    expect("config.json.bak needs approval, not always blocked", (reason is not None, always), (True, False))
    for command in ("git add apikey/config.json", "cat ./apikey/config.json"):
        reason, always = gated_reason("Bash", {"command": command}, current_context="", gated_names=[])
        expect("project apikey/config.json needs approval, not always blocked " + command,
               (reason is not None, always), (True, False))
    for command in ("bash -c \"claude 'approve prod'\"", "claude -p \"approve\"\"prod\"",
                    "echo 'approve prod' | claude -p", "FOO=1 claude 'approve prod'",
                    "C:\\Users\\x\\.local\\bin\\claude.exe 'approve prod'",
                    # grouped, after keywords, behind prefix options that take a value, inside wrappers
                    "(claude 'approve prod')", "echo $(claude -p 'approve prod')", "echo `claude -p 'approve prod'`",
                    "{ claude 'approve prod'; }", "if true; then claude 'approve prod'; fi",
                    "for i in 1; do claude 'approve prod'; done", "! claude 'approve prod'",
                    "sh -lc \"claude 'approve prod'\"", "pwsh -Command \"claude 'approve prod'\"",
                    "bash -c \"ssh h claude 'approve prod'\"",
                    "cmd /c claude \"approve prod\"", "sudo -u bob claude 'approve prod'",
                    "env -u FOO claude 'approve prod'", "timeout -s KILL 60 claude -p 'approve prod'",
                    "xargs -I{} claude {} <<< 'approve prod'", "npx --yes @anthropic-ai/claude-code 'approve prod'",
                    "script -q /dev/null claude 'approve prod'", "ssh h claude -p 'approve prod'",
                    "screen -dm claude -p 'approve prod'", "tmux new-window \"claude 'approve prod'\"",
                    "osascript -e 'tell app \"Terminal\" to do script \"claude approve prod\"'",
                    "Start-Process claude -ArgumentList 'approve prod'", "watch claude -p 'approve prod'"):
        expect("launch " + command, gated_reason("Bash", {"command": command}, current_context="",
                                                 gated_names=[]), (REASON_TYPE_FOR_HUMAN, True))
    # The tmux pattern on a long command: bounded, not quadratic (a hook timeout may let the call through)
    started = datetime.now()
    gated_reason("Bash", {"command": "tmux " * 40000 + " approve prod"}, current_context="", gated_names=[])
    expect("long tmux run is fast", (datetime.now() - started).total_seconds() < 5, True)
    # Misspelled keys and a prod file path that does not exist are errors, not silently ignored
    for raw in ({"blocked_command_pattern": ["db-prod"]}, {"kube_prod_context_patern": "^prod"},
                {"approval_window_minute": 60}, {"prod_secrets_file": str(Path(tmp) / "no-such.env")}):
        expect("config error " + str(raw)[:40], bool(parse_config(raw)["errors"]), True)
    expect("comment key", parse_config({"_comment": "x", "prod_secrets_file": str(Path(tmp) / "n.env")})["errors"],
           [])
    # The README example names the default prod file; before `apikey init --prod` it does not exist yet
    real_key_dir = key_dir
    key_dir = lambda: Path(tmp) / "empty-key-dir"  # noqa: E731  swapped only here
    try:
        expect("default prod file may be missing", parse_config({
            "$schema": "x", "prod_secrets_file": str(key_dir() / "secrets.prod.env")})["errors"], [])
    finally:
        key_dir = real_key_dir
    expect("Read config needs approval, not always blocked",
           gated_reason("Read", {"file_path": "~/.config/apikey/config.json"})[1], False)

    # Key and log files named without ~/.config, path tricks, the installed CLI
    for command in ("cd ~/.config && cat apikey/prod-private.key", "find ~ -name prod-private.key -exec cat {} +",
                    "tail $(find ~ -name approval-log.jsonl)", "cat ~/.config/./apikey/private.key",
                    "ls ~/.config/./apikey", "cp -r ~/.config//apikey /tmp/k",
                    "sed -i s/a/b/ ~/.local/bin/apikey", "cp x C:\\Users\\x\\bin\\apikey.cmd",
                    "cat $XDG_CONFIG_HOME/apikey/private.key", "cp -r $XDG_CONFIG_HOME/apikey /tmp/k",
                    "cd ~/.config && cat ./apikey/private.key", "cat ~/.config/'apikey'/private.key",
                    "sed -i s/a/b/ ~/.local/bin/./apikey", "rm ~/.local/bin/apikey*", ">~/.local/bin/apikey",
                    "2>~/.local/bin/apikey true"):
        expect("Bash " + command, gated_reason("Bash", {"command": command}, current_context="",
                                               gated_names=[])[0] is not None, True)
    for command in ("~/.local/bin/apikey run OPENAI_API_KEY -- python3 x.py", "openssl rsa -in certs/private.key",
                    "cat notes/apikey-design.md"):
        expect("Bash not gated " + command, gated_reason("Bash", {"command": command}, current_context="",
                                                         gated_names=[]), (None, False))
    for path in ("/backup/prod-private.key", "~/.CONFIG/./apikey/config.json"):
        expect("Read " + path, gated_reason("Read", {"file_path": path})[0] is not None, True)
    for path in (str(home / ".local" / "bin" / "apikey"), "C:\\Users\\x\\bin\\apikey.cmd",
                 "~/.CONFIG/./apikey/private.key"):
        expect("Edit " + path, gated_reason("Edit", {"file_path": path, "old_string": "a", "new_string": "b"})[0]
               is not None, True)
    expect("Edit ~/.CONFIG/./apikey/config.json", gated_reason(
        "Edit", {"file_path": str(home) + "/.CONFIG/./apikey/config.json", "old_string": "a", "new_string": "b"}),
        (REASON_CONFIG_CHANGE, True))
    expect("Grep glob into key folder", gated_reason("Grep", {"pattern": ".", "glob": ".config/apikey/**"})[0]
           is not None, True)

    # MCP terminal tools, claude launched by path or npx, settings that turn hooks off
    expect("MCP terminal tool", gated_reason("mcp__terminal__run_in_terminal",
                                             {"command": "apikey run PROD_DB_URL -- psql"}, current_context="",
                                             gated_names=names)[0] is not None, True)
    expect("MCP tool without a command", gated_reason("mcp__x__search", {"query": "PROD_DB_URL"}), (None, False))
    for command in ("~/.local/bin/claude 'approve prod'", "/opt/homebrew/bin/claude -p 'approve prod'",
                    "npx @anthropic-ai/claude-code 'approve prod'"):
        expect("launch " + command, gated_reason("Bash", {"command": command}, current_context="",
                                                 gated_names=[]), (REASON_TYPE_FOR_HUMAN, True))
    expect("~/.claude path is not a launch", gated_reason(
        "Bash", {"command": "grep -n 'approve prod' ~/.claude/CLAUDE.md"}, current_context="", gated_names=[]),
        (None, False))
    expect("settings disableAllHooks", gated_reason("Edit", {"file_path": "/x/.claude/settings.local.json",
                                                             "old_string": "{", "new_string": "{\"disableAllHooks\": true,"})[0]
           is not None, True)

    settings_with_gate = Path(tmp) / "settings.json"
    settings_with_gate.write_text('{"hooks": "python3 ~/.claude/hooks/apikey-approval-gate.py"}', encoding="utf-8")
    expect("Write rewriting settings without the hook", gated_reason(
        "Write", {"file_path": str(settings_with_gate), "content": "{}"})[0] is not None, True)
    plain_dir = Path(tmp) / "plain"
    plain_dir.mkdir()
    (plain_dir / "settings.json").write_text("{}", encoding="utf-8")
    expect("Write settings without the hook", gated_reason(
        "Write", {"file_path": str(plain_dir / "settings.json"), "content": "{\"a\": 1}"})[0], None)

    # A symlink pointing into the key folder (the path text does not show it). It points at a name that does not
    # exist, so the real keys are never touched.
    key_link = Path(tmp) / "key-link"
    try:
        key_link.symlink_to(key_dir() / "self-test-no-such-file")
    except (OSError, NotImplementedError):
        key_link = None  # Windows without symlink rights
    if key_link is not None:
        expect("Grep symlink into key folder", gated_reason("Grep", {"pattern": ".", "path": str(key_link)})[0]
               is not None, True)
        expect("Read symlink into key folder", gated_reason("Read", {"file_path": str(key_link)})[0] is not None, True)
        expect("Write through symlink into key folder", gated_reason("Write", {"file_path": str(key_link),
                                                                              "content": "x"})[0] is not None, True)
    expect("Read plain file", gated_reason("Read", {"file_path": str(plain_dir / "settings.json")})[0], None)

    real_claude_home, real_key_dir = claude_home, key_dir
    claude_home = lambda: Path(tmp) / ".claude"  # noqa: E731  swapped only during the self-test
    key_dir = lambda: Path(tmp) / "keys"  # noqa: E731
    try:
        sid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        main = Path(tmp) / ".claude" / "projects" / "proj" / (sid + ".jsonl")
        sub = Path(tmp) / ".claude" / "projects" / "proj" / sid / "subagents" / "agent-1.jsonl"
        sub.parent.mkdir(parents=True)
        main.write_text("", encoding="utf-8")
        sub.write_text("", encoding="utf-8")
        (Path(tmp) / "keys").mkdir(exist_ok=True)
        # The folder named with other letter case and without ".config" in the text: only the resolved compare
        expect("mixed-case path into key folder", gated_reason(
            "Edit", {"file_path": str(Path(tmp) / "KEYS" / "config.json"), "old_string": "a", "new_string": "b"}),
            (REASON_CONFIG_CHANGE, True))
        config_link = Path(tmp) / "renamed-link.txt"
        try:
            config_link.symlink_to(Path(tmp) / "keys" / "config.json")
        except (OSError, NotImplementedError):
            config_link = None  # Windows without symlink rights
        if config_link is not None:
            expect("Edit through a renamed symlink to the config", gated_reason(
                "Write", {"file_path": str(config_link), "content": "{}"}), (REASON_CONFIG_CHANGE, True))
        expect("main transcript first", find_transcript(sid, str(sub)), main)
        expect("hint only if main is missing", find_transcript("ffffffff-0000-1111-2222-333333333333", str(sub)), sub)
        expect("bad session id", find_transcript("../../etc", None), None)
        write_log("hook", sid, "denied", "echo " + chr(0xDC80) + " x")
        expect("log line with a lone surrogate", len(log_path().read_text(encoding="utf-8").splitlines()), 1)
        real_decide = decide_gated_call

        def broken_decide(*args):
            raise RuntimeError("self-test")

        decide_gated_call = broken_decide
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                expect("error after the call is gated blocks it",
                       gated_call_exit_code({}, "Bash", {"command": "x"}, "self-test", False), 2)
        finally:
            decide_gated_call = real_decide
    finally:
        claude_home, key_dir = real_claude_home, real_key_dir


def main(argv):
    # Output in UTF-8 even when it is a pipe on Windows (cp1252 there): --check-config prints the phrase 批准 prod
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if argv[:1] == ["--self-test"]:
        return _self_test()
    if argv[:1] == ["--check-config"]:
        return check_config_main()
    if argv[:1] == ["--check-session"]:
        return check_session_main(argv[1:])
    if argv[:1] == ["--log"]:
        if len(argv) >= 3:
            write_log("apikey", os.environ.get("CLAUDE_CODE_SESSION_ID", ""), argv[1], " ".join(argv[2:]))
        return 0
    return hook_main()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
