#!/usr/bin/env python3
"""apikey-approval-gate: production secrets need a line the human typed, such as "approve prod".

A Claude Code PreToolUse hook, plus a helper that `apikey` calls before it decrypts a production secret.

What counts as "touching production":
  - a shell command that names any variable in the production secrets file (names are read from the
    ciphertext file without decrypting it);
  - kubectl / helm / k9s / ... against a context that matches `kube_prod_context_pattern`: named anywhere in
    the command, given as a variable (or `kubectx -`) so it cannot be resolved, or the current context
    when the command does not pick one; commands chained with && ; | and line continuations are checked
    segment by segment;
  - any `blocked_command_patterns` from the config (production hostnames, cloud CLI calls, ...);
  - the gate itself: apikey.py, this script, the production secrets file, and everything in
    ~/.config/apikey (private keys, config, access log). Naming them in a command, Read / Grep / Edit /
    Write on them, or removing this hook from a Claude Code settings file all need approval.

Three modes:
  1. PreToolUse hook (matcher Bash|PowerShell|Monitor|Read|Grep|Edit|Write|MultiEdit|NotebookEdit).
     A call that touches production is allowed only if the session transcript has the approval phrase,
     typed by the human, within the approval window. Otherwise exit 2 (Claude Code blocks the call and
     shows the message to the model). Both outcomes are logged. Typing the phrase into a terminal for the
     human (tmux send-keys, osascript keystroke, ...) or starting a new `claude` session with the phrase
     as its prompt is always blocked. Once a call is judged to touch production, any error while checking
     the approval or writing the log blocks it.
  2. `--check-session <session id> [names...]`: exit 0 if the session is approved, else 3. Used by apikey.
  3. `--log <decision> <detail>`: append one log line. Used by apikey when the human uses it directly.
  Also `--self-test` (offline, touches nothing in your home) and `--check-config`.

"Typed by the human" means a transcript entry with type=user and origin.kind=human, or a message the human
queued while the agent was working (type=attachment, attachment.type=queued_command, commandMode=prompt,
attachment.origin.kind=human). Neither may be isMeta or isSidechain. Messages from other sessions (peer),
background task notifications, compaction summaries (no origin) and anything the model wrote do not count.
One whole line must be the phrase, optionally followed by . or ! ("don't approve prod", "approve prod?" and
"approve prod after I see the SQL" do not count). The transcript is looked up by session id, so a subagent's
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
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

CLOCK_SKEW = timedelta(minutes=5)
# Only the last 48 MB of the transcript is read: messages from the approval window are always in there.
TRANSCRIPT_TAIL_BYTES = 48 * 1024 * 1024

DEFAULT_APPROVAL_PHRASE = "approve prod"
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
KEY_DIR_SHELL_RE = re.compile(r"\.config[\\/]+apikey(?![\w.-])", re.IGNORECASE)
# File names in a Grep glob that point at a key or the log
KEY_FILE_GLOB_RE = re.compile(r"(?<![\w-])(?:prod-)?private\.key|approval-log\.jsonl", re.IGNORECASE)
# A trailing / or \ means a path segment (deploy/helm/values.yaml), not running the tool; kubectl.exe counts.
KUBE_TOOL_RE = re.compile(r"(?<![\w-])(kubectl|kubelogin|helm|k9s|stern|kubectx|kubens)(?![\w/\\-])")
# helm calls it --kube-context
KUBE_CONTEXT_FLAG_RE = re.compile(r"--(?:kube-)?context(?:=|\s+)['\"]?([^\s'\";|&]+)")
# Only reads the local kubeconfig, never talks to a cluster
KUBE_LOCAL_ONLY_RE = re.compile(r"(?<![\w-])kubectl\s+config\s+(?:current-context|get-contexts)\b")
# Segments of a command chained with && || ; | & or newlines, judged one by one
SHELL_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||[;|&\n]")
# Backslash (bash) or backtick (PowerShell) + newline continues the same command: join before splitting,
# or a --context on the next line would be judged as its own segment.
LINE_CONTINUATION_RE = re.compile(r"[\\`]\r?\n")
# The captured value must not be an option: set-context --current --namespace=$NS only changes the namespace.
KUBE_SWITCH_RE = re.compile(
    r"(?:use-context|set-context|set\s+current-context|kubectx)\s+['\"]?(?:--current\s+)?(?!--)([^\s'\";|&]+)")
# A context given as a variable / command substitution, or `kubectx -` (previous): cannot tell which cluster.
UNRESOLVED_KUBE_CONTEXT_RE = re.compile(r"^-$|[$`]")
# Typing into a terminal or window on the human's behalf (tmux short forms send / setb / loadb / pasteb too)
TYPE_FOR_HUMAN_RE = re.compile(r"(send-keys|keystroke|SendKeys|send_keys|sendkeys|xdotool|write\s+text|set-buffer"
                               r"|load-buffer|paste-buffer"
                               r"|(?<![\w-])(?:tmux|psmux)\b[^\n;&|]*?\s(?:send|setb|loadb|pasteb)(?![\w-]))",
                               re.IGNORECASE)
# Starting a new claude session; a path segment (~/.claude/...) does not count.
CLAUDE_LAUNCH_RE = re.compile(r"(?<![\w./\\-])claude(?![\w./\\-])", re.IGNORECASE)
# Variable names in a dotenvx file. The public key's name contains a hyphen, so it never matches.
ENV_NAME_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", re.MULTILINE)

SHELL_TOOLS = {"Bash", "PowerShell", "Monitor"}
EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}

DENY_MESSAGE = (
    "apikey-approval-gate blocked this call: it touches production data ({reason}). "
    "This needs the human's approval. First write out the exact command and why you need it, then ask them "
    "to reply with a line that says only \"{phrase}\". After that, this session may do it for {minutes} minutes. "
    "Messages from other sessions do not count. Do not rewrite the command, switch tools, or find another way "
    "around this check.\n")
TYPE_FOR_HUMAN_MESSAGE = (
    "apikey-approval-gate blocked this call: it types the approval phrase into a terminal, window or new session. "
    "Only the human may type it. This is blocked even when the session is approved.\n")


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


def parse_config(raw):
    """Turn the config file's JSON object into what the gate uses. Bad entries are reported in "errors" and
    replaced by defaults, so a typo cannot switch the whole gate off."""
    errors = []
    if not isinstance(raw, dict):
        errors.append("config is not a JSON object")
        raw = {}
    phrase = raw.get("approval_phrase", DEFAULT_APPROVAL_PHRASE)
    if not isinstance(phrase, str) or not phrase.split():
        errors.append("approval_phrase must be a non-empty string")
        phrase = DEFAULT_APPROVAL_PHRASE
    phrase = " ".join(phrase.split())
    minutes = raw.get("approval_window_minutes", DEFAULT_APPROVAL_WINDOW_MINUTES)
    if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or not 0 < minutes <= 24 * 60:
        errors.append("approval_window_minutes must be a number between 0 and 1440")
        minutes = DEFAULT_APPROVAL_WINDOW_MINUTES
    prod_file = raw.get("prod_secrets_file", str(key_dir() / "secrets.prod.env"))
    if not isinstance(prod_file, str) or not prod_file.strip():
        errors.append("prod_secrets_file must be a path")
        prod_file = str(key_dir() / "secrets.prod.env")
    kube_pattern = raw.get("kube_prod_context_pattern", DEFAULT_KUBE_PROD_CONTEXT_PATTERN)
    kube_re = None
    if kube_pattern:
        try:
            kube_re = re.compile(kube_pattern, re.IGNORECASE)
        except (re.error, TypeError):
            errors.append("kube_prod_context_pattern is not a valid regex; using the default")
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
            blocked.append((re.compile(pattern, re.IGNORECASE), str(reason or "matches " + pattern)))
        except (re.error, TypeError):
            errors.append("blocked_command_patterns has an invalid entry: " + repr(item))
    first_token = phrase.split()[0]
    return {
        "approval_phrase": phrase,
        "approval_window": timedelta(minutes=minutes),
        "approval_minutes": minutes,
        "prod_secrets_file": Path(os.path.expanduser(prod_file)),
        "kube_prod_context_re": kube_re,
        "blocked_command_patterns": blocked,
        # One whole line must be the phrase (optional trailing . or !); a question or a condition is not approval.
        "approval_line_re": re.compile(r"^" + WHITESPACE + "*" + phrase_regex_body(phrase)
                                       + r"[ \t\u3000。.!！\r]*$", re.IGNORECASE | re.MULTILINE),
        "approval_phrase_re": re.compile(phrase_regex_body(phrase), re.IGNORECASE),
        "approval_first_token": first_token.lower(),
        # Cheap byte filter before parsing a transcript line: the first word, raw or JSON-escaped
        "approval_token_bytes": {first_token.lower().encode("utf-8"),
                                 json.dumps(first_token.lower())[1:-1].encode("ascii")},
        "errors": errors,
    }


_config = None


def config():
    global _config
    if _config is None:
        try:
            raw = json.loads(config_path().read_text(encoding="utf-8-sig"))
        except FileNotFoundError:
            raw = {}
        except (OSError, ValueError) as e:
            parsed = parse_config({})
            parsed["errors"].insert(0, "cannot read " + str(config_path()) + " (" + e.__class__.__name__
                                    + "); using defaults")
            _config = parsed
            return _config
        _config = parse_config(raw)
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
    except OSError:
        return []
    return sorted({n for n in found if not n.startswith("DOTENV_")})


def existing_file_text(file_path):
    try:
        return Path(file_path).expanduser().read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""


def resolved_key_dir_relation(path_text):
    """'inside' if the path resolves into ~/.config/apikey (or is it), 'ancestor' if it is a parent of it
    (a Grep there would read the keys), else None. Symlinks pointing into the folder count too."""
    if not path_text:
        return None
    try:
        target = Path(path_text).expanduser().resolve()
        folder = key_dir().resolve()
    except (OSError, ValueError, RuntimeError):
        return None
    if target == folder or folder in target.parents:
        return "inside"
    if target in folder.parents:
        return "ancestor"
    return None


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
        lowered = raw.lower()
        if b'"human"' not in raw or not any(token in lowered for token in cfg["approval_token_bytes"]):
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
    if KEY_DIR_SHELL_RE.search(command):
        return "the command touches ~/.config/apikey (private keys, config, access log)"
    for pattern, reason in cfg["blocked_command_patterns"]:
        if pattern.search(command):
            return reason
    prod_context_re = cfg["kube_prod_context_re"]
    if prod_context_re is None:
        return None
    joined = LINE_CONTINUATION_RE.sub(" ", command)
    kube_segments = [s for s in SHELL_SEGMENT_SPLIT_RE.split(joined) if KUBE_TOOL_RE.search(s)]
    if not kube_segments:
        return None
    # A production context name is not always after --context: in a for loop, a variable, set current-context.
    # Any kube tool plus a production name anywhere in the command is gated, unless it only reads kubeconfig.
    if prod_context_re.search(command) and not all(KUBE_LOCAL_ONLY_RE.search(s) for s in kube_segments):
        return "a kubectl / helm command names a production context"
    ctx = current_context
    for segment in kube_segments:
        explicit = KUBE_CONTEXT_FLAG_RE.findall(segment) + KUBE_SWITCH_RE.findall(segment)
        if any(UNRESOLVED_KUBE_CONTEXT_RE.search(c) for c in explicit):
            return "the kubectl / helm context is a variable or 'previous', so it may be production"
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
    if tool_name in SHELL_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None, False
        if cfg["approval_first_token"] in command.lower() and (
                TYPE_FOR_HUMAN_RE.search(command)
                or (CLAUDE_LAUNCH_RE.search(command) and cfg["approval_phrase_re"].search(command))):
            return "typing the approval phrase for the human, or opening a claude session with it", True
        return shell_command_reason(command, current_context, gated_names), False
    file_path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not isinstance(file_path, str):
        file_path = ""
    if tool_name == "Read":
        if KEY_DIR_PATH_RE.search(file_path) or resolved_key_dir_relation(file_path):
            return "reading ~/.config/apikey (private keys, config, access log)", False
        return None, False
    if tool_name == "Grep":
        # Grep's content mode prints file contents, and a folder means every file in it
        grep_path = tool_input.get("path") if isinstance(tool_input.get("path"), str) else ""
        grep_glob = tool_input.get("glob") if isinstance(tool_input.get("glob"), str) else ""
        if (KEY_DIR_PATH_RE.search(grep_path) or resolved_key_dir_relation(grep_path)
                or KEY_FILE_GLOB_RE.search(grep_path + " " + grep_glob)):
            return "searching ~/.config/apikey or a private key / access log", False
        return None, False
    if tool_name in EDIT_TOOLS:
        if gate_files_re().search(file_path):
            return "changing the gate's own files", False
        if KEY_DIR_PATH_RE.search(file_path) or resolved_key_dir_relation(file_path) == "inside":
            return "changing ~/.config/apikey (private keys, config, access log)", False
        if CLAUDE_SETTINGS_FILE_RE.search(file_path):
            if GATE_REGISTRATION_MARK in edit_payload_text(tool_input):
                return "changing the registration of this hook", False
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
    sys.stderr.reconfigure(encoding="utf-8")
    try:
        data = json.load(sys.stdin)
    except ValueError:
        return 0
    if not isinstance(data, dict):
        return 0
    tool_name = data.get("tool_name") or ""
    tool_input = data.get("tool_input")
    reason, always_deny = gated_reason(tool_name, tool_input)
    if reason is None:
        return 0
    return gated_call_exit_code(data, tool_name, tool_input, reason, always_deny)


def gated_call_exit_code(data, tool_name, tool_input, reason, always_deny):
    """The call touches production: from here on any error blocks it (exit 1 would let it run). Errors before this
    point still allow, so a bug in the gate cannot block every tool call in every session."""
    try:
        return decide_gated_call(data, tool_name, tool_input, reason, always_deny)
    except Exception as e:  # noqa: BLE001
        try:
            cfg = config()
            sys.stderr.write(DENY_MESSAGE.format(reason=reason + "; error while checking: " + e.__class__.__name__,
                                                 phrase=cfg["approval_phrase"], minutes=cfg["approval_minutes"]))
        except Exception:  # noqa: BLE001  still blocked even if the message cannot be written
            pass
        return 2


def decide_gated_call(data, tool_name, tool_input, reason, always_deny):
    cfg = config()
    session_id = data.get("session_id") if isinstance(data.get("session_id"), str) else ""
    what = describe(tool_name, tool_input)
    if always_deny:
        write_log("hook", session_id, "denied-always", reason + " | " + what)
        sys.stderr.write(TYPE_FOR_HUMAN_MESSAGE)
        return 2
    now = datetime.now(timezone.utc)
    approved_at = latest_approval(find_transcript(session_id, data.get("transcript_path")), now)
    if approved_at is not None:
        write_log("hook", session_id, "allowed", "approved at " + approved_at.astimezone().strftime("%H:%M:%S")
                  + " | " + reason + " | " + what)
        return 0
    write_log("hook", session_id, "denied", reason + " | " + what)
    sys.stderr.write(DENY_MESSAGE.format(reason=reason, phrase=cfg["approval_phrase"], minutes=cfg["approval_minutes"]))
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
    print("approval phrase:      " + cfg["approval_phrase"])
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
        ("cat ~/.config/apikey/config.json", "", True),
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
                       ("approve prod after I see the command", False), ("approve prod, read only", False)]:
        expect("approval line " + repr(line), bool(line_re.search(line)), want)
    zh = parse_config({"approval_phrase": "批准 prod"})
    for line, want in [("批准 prod", True), ("批准prod", True), ("\u3000批准 PROD。", True), ("批准 prod！", True),
                       ("先别批准 prod", False), ("批准 prod？", False), ("批准 prod,但只读", False)]:
        expect("zh approval line " + repr(line), bool(zh["approval_line_re"].search(line)), want)
    bad = parse_config({"approval_phrase": "  ", "approval_window_minutes": "30", "kube_prod_context_pattern": "(",
                        "blocked_command_patterns": ["ok", "("]})
    expect("bad config falls back", (bad["approval_phrase"], bad["approval_minutes"], bad["kube_prod_context_re"].pattern,
                                     len(bad["blocked_command_patterns"]), len(bad["errors"])),
           (DEFAULT_APPROVAL_PHRASE, DEFAULT_APPROVAL_WINDOW_MINUTES, DEFAULT_KUBE_PROD_CONTEXT_PATTERN, 1, 4))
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

    real_config = config()
    set_config(zh)
    try:
        expect("zh phrase, \\u escaped", run([json.dumps({"type": "user", "timestamp": "2026-12-03T20:25:00Z",
                                                          "origin": {"kind": "human"},
                                                          "message": {"content": "批准 prod"}})]) is not None, True)
        expect("zh phrase, raw", run([entry("批准 prod", 3)]) is not None, True)
        expect("zh phrase typed for human", gated_reason("Bash", {"command": "tmux send-keys -t s '批准' Enter"},
                                                         current_context="", gated_names=[]), (
            "typing the approval phrase for the human, or opening a claude session with it", True))
    finally:
        set_config(real_config)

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
