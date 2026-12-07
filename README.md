# agent-keyring

**Your AI coding agent can use your everyday API keys on its own. For production secrets, you type one line first.**

```
you   > approve prod
agent > apikey run PROD_DB_URL -- python3 count_signups.py      ✓ allowed (approved 2 min ago)
...31 minutes later...
agent > apikey run PROD_DB_URL -- python3 count_signups.py      ✗ blocked: ask the human first
```

▶ 90-second demo: [YouTube (English)](https://www.youtube.com/watch?v=__ytmNExw50) · [Bilibili (中文)](https://www.bilibili.com/video/BV1nokmzZEL5)

Two small, dependency-free Python scripts for [Claude Code](https://code.claude.com):

- **`apikey`** keeps secrets encrypted with [dotenvx](https://dotenvx.com) and hands them to one command at a
  time: `apikey run NAME -- command`. Nothing is loaded into your shell, nothing is printed.
- **`apikey-approval-gate`** is a Claude Code hook. Commands that touch production (a production secret, a
  production Kubernetes context, a production hostname) are blocked until **you** type the approval phrase in
  that session. The approval lasts 30 minutes. Every use is logged.

## Why

Agents are most useful with real access, and most dangerous with it too. I wanted my agent to keep using my
OpenAI and search keys all day without asking, while my production database stayed behind a deliberate,
human step. Not a permission pop-up that I click through out of habit, but a line I have to mean.

The hard part is "typed by the human". Claude Code puts plenty of text into a session that you never typed:
messages from other agent sessions, background task notifications, compaction summaries, scheduled prompts.
The hook reads the session transcript and only counts a message whose origin is the human (including messages
you queue while the agent is busy). It also refuses to let the agent type the phrase for you, for example with
`tmux send-keys` or by opening a new `claude` session with the phrase as its prompt.

## How it works

```
                      ┌──────────── Claude Code session ────────────┐
 you type ──────────► │ transcript: {"type":"user",                 │
 "approve prod"       │   "origin":{"kind":"human"}, ... }          │
                      │                                             │
                      │ agent calls a tool ──► PreToolUse hook      │
                      │                        apikey-approval-gate │
                      └─────────────────────────────┬───────────────┘
                                                    │ touches production?
                                     no ◄───────────┤
                                     (allow,        │ yes: approval typed by the human
                                      no log)       │ within 30 minutes?
                                                    ├── yes → allow, log
                                                    └── no  → block (exit 2), log,
                                                              tell the agent to ask you

  apikey run PROD_DB_URL -- cmd
      ├─ in a Claude Code session → same approval check, then decrypt with the production key
      ├─ another AI tool          → refused
      ├─ your own terminal        → allowed, logged
      └─ no terminal at all       → refused
```

Two independent checks, on purpose:

1. **The hook** looks at what the agent is about to do: shell commands, file reads, searches and edits.
   It blocks anything that names a production secret, a production Kubernetes context, a pattern from your
   config, or the gate's own files (the scripts, the keys, the config and the log). Without your approval the
   agent cannot touch them; with it, every touch is logged. Three things stay blocked even after you approve,
   because only you may do them: typing the approval phrase for you, changing the config, and running any
   shell command while the config has an error.
2. **`apikey`** checks again right before decrypting. Production secrets live in a separate dotenvx file with
   their own private key. Even if a command slips past the hook, decryption still needs the approval.

## What it protects against, and what it doesn't

It is a **rule, a speed bump and a record**, not a lock.

It stops the mistakes an honest agent makes: forgetting to ask, deciding on its own that "just a quick read" of
production is fine, a subagent or a scheduled task acting without you, a message from another agent session
being mistaken for your approval. And it leaves a log of every production access, allowed or denied.

It does **not** stop an agent that is determined to get around it. Hooks run as you, on your machine. An agent
could edit the transcript, decrypt with dotenvx directly if it can read the key, or type into another window
in ways the hook does not recognise. If you need a real boundary, run the agent where production credentials
do not exist at all.

## Install

Needs Python 3.9+, [dotenvx](https://dotenvx.com/docs/install) 2.x (tested with 2.30.0) and Claude Code.

```sh
# 1. the CLI
cp bin/apikey.py ~/.local/bin/apikey && chmod +x ~/.local/bin/apikey
#    (Windows: copy bin/apikey.py and bin/apikey.cmd into a folder on PATH)

# 2. the hook
mkdir -p ~/.claude/hooks && cp hooks/apikey-approval-gate.py ~/.claude/hooks/
#    then add the PreToolUse entry from examples/claude-settings-hook.json to ~/.claude/settings.json

# 3. the secrets files and their keys (in ~/.config/apikey)
apikey init            # everyday secrets
apikey init --prod     # production secrets, separate key

# 4. add secrets (typed, hidden)
apikey add OPENAI_API_KEY
apikey add --prod PROD_DB_URL

# 5. check
python3 ~/.claude/hooks/apikey-approval-gate.py --check-config
```

The `.env` files hold only ciphertext and a public key, so you can keep them in a private git repo and sync them
across machines (set `secrets_file` / `prod_secrets_file` in the config). Never commit the `.key` files: copy
them to your other machines by hand.

## Everyday use

```sh
apikey names                                   # list names, decrypts nothing
apikey run OPENAI_API_KEY -- python3 app.py    # this command, this key, nothing else
apikey check                                   # do my keys still work? (a few well-known providers)
```

When the agent needs production, it gets blocked and asks you, with the exact command and the reason.
You reply with a line that says only:

```
approve prod
```

`批准 prod` works too, out of the box; set your own phrases in the config.
"approve prod?", "don't approve prod" or "approve prod after I see the SQL" do not count. The approval
covers this session (and its subagents) for 30 minutes. Messages from other sessions never count.

Production secrets are only given to `apikey run`, never `apikey get`, inside an agent session: `get` would print
the value into the conversation, where it stays long after the window closes.

## Configuration

Optional, in `~/.config/apikey/config.json` (the hook protects this file too):

```json
{
  "secrets_file": "~/.config/apikey/secrets.env",
  "prod_secrets_file": "~/.config/apikey/secrets.prod.env",
  "approval_phrase": ["approve prod", "批准 prod"],
  "approval_window_minutes": 30,
  "kube_prod_context_pattern": "prod",
  "blocked_command_patterns": [
    {"pattern": "db-prod\\.example\\.internal", "reason": "the command names the production database host"}
  ]
}
```

| Key | Default | Meaning |
|---|---|---|
| `secrets_file` | `~/.config/apikey/secrets.env` | everyday secrets (dotenvx) |
| `prod_secrets_file` | `~/.config/apikey/secrets.prod.env` | production secrets; every name in it is gated |
| `approval_phrase` | `approve prod` and `批准 prod` | one phrase or a list of phrases, in any language; any of them approves. Each needs at least 4 characters (spaces not counted), so a stray "ok" never counts |
| `approval_window_minutes` | `30` | how long one approval lasts (at most 1440) |
| `kube_prod_context_pattern` | `prod` | regex for production kubectl / helm contexts, tried on the whole command and on each word; only `null` turns the Kubernetes check off |
| `blocked_command_patterns` | none | extra regexes that count as production (hostnames, cloud CLI calls), tried on the whole command and on each `&&` / `;` / `\|` segment |

If the file cannot be read, has a bad value or a misspelled key, or sets `prod_secrets_file` to a path other
than the default that does not exist, the hook blocks every shell command until you fix it, so a typo cannot
quietly switch part of the gate off. Keys starting with `_` (comments) or `$` (such as `$schema`) are ignored.
Run `--check-config` after every edit; it lists the problems.

The log is `~/.config/apikey/approval-log.jsonl`. Passwords, tokens and connection-string credentials in
logged commands are masked; secret names are kept, so you can see what was used.

## Known limits

- **New terminals look like you.** A tmux window or `ssh -t` session started by the agent has a terminal and no
  agent environment variables, so `apikey` treats it as you. The log records the tmux pane and ssh source.
- **Approved means approved.** Within the window, `apikey run NAME -- printenv NAME` would print the value, and
  the agent may read the private keys, edit the gate's scripts or clear the log (each of those is logged first).
  Only the config file is off limits after approval, and only when it is named: deleting or moving the whole
  folder with an approval would take the config with it, and the gate falls back to its defaults.
- **Settings edits.** Removing this hook's entry or adding `disableAllHooks` with the Edit / Write tools is
  guarded. Changing the hook's `matcher` so it no longer fires, or rewriting the file with `sed` or `jq` from
  the shell, is not.
- **MCP tools** count as a shell when their input has a `command` string; one that takes its command under
  another name is not checked.
- **Starting claude** is recognised as the command word of a segment (also by full path, behind `env` / `sudo` /
  `npx` / `time`, after `then` / `do`, inside `bash -c "..."` or a quoted argument such as
  `tmux new-window "claude ..."`), and as a bare `claude` word anywhere in the command (`ssh host claude ...`),
  not every way a program can be started. The other side of this: a commit message or `echo` text in which a
  line or a `;` / `&&` / `|` part starts with `claude` (also after a `-` list marker or a word like `if` /
  `then` / `time`) and also contains the phrase is blocked too, even when approved. Write such a message to a
  file and use `git commit -F`.
- **Typing into a terminal** (`tmux send-keys`, `osascript ... keystroke`, ...) is blocked whenever the text
  contains the phrase's first word on its own (`approve`, `批准`), even without `prod`: the rest could follow in
  the next call. `approve production` or a path like `~/src/approve` does not count.
- **Paths relative to a `cd`.** `cd ~/.config && tar cf k.tar apikey` or `cd ~/.local/bin && sed -i ... apikey`
  is not recognised. (`apikey/config.json` and `./apikey/...` as words are, so in a project of your own with an
  `apikey/` folder at its top, shell commands naming those files need approval.)
- **Paths built by code.** The key folder is recognised as text in a command (`~/.config/apikey`,
  `$XDG_CONFIG_HOME/apikey/config.json`, `apikey/prod-private.key`). A path assembled at run time, such as Python
  `Path.home() / ".config" / "apikey"`, is not.
- **A search with no path** is judged by its target, not by the session's working directory: a Grep without a
  path in a session started in your home folder is not blocked.
- **Transcript format.** "Typed by the human" relies on Claude Code transcript fields (`origin.kind`, queued
  command attachments) that are not a documented API. `--self-test` covers the shapes this was built against;
  re-run it after Claude Code updates.
- **Not verified:** whether Claude Code lets a call through when a hook times out (the example sets a 10 second
  timeout; the hook normally answers in well under a second).
- **Other ways to production** (a cloud CLI fetching a secret, a database GUI) are only covered if you add
  patterns for them.

## Tests

```sh
python3 -I hooks/apikey-approval-gate.py --self-test   # the hook, offline
python3 -B tests/test_apikey.py                        # apikey + hook end to end, fake dotenvx, temporary home
```

CI runs both on Linux, macOS and Windows with Python 3.9 and 3.13.

## Related work

- Secret injection per command: [1Password `op run`](https://developer.1password.com/docs/cli/secrets-environment-variables),
  [Infisical](https://infisical.com/blog/your-ai-coding-agent-is-reading-your-env-file),
  [Doppler](https://doppler.com/agents). `apikey` is the same idea, local and file-based on top of dotenvx.
- Hooks that block or ask before production commands, such as
  [guarding AWS production profiles](https://dev.to/gabriele_mariotti_0596f87/guardrails-with-hooks-how-i-protect-aws-production-profiles-in-claude-code-3pbl).
  I could not find one that takes the approval from a line the human typed and checks where each message came
  from. If you know one, please open an issue.
- Approval gateways that sit between agents and infrastructure, such as [hoop.dev](https://hoop.dev).

## License

MIT
