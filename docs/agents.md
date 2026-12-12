# Using karambit from an AI agent

Copy this section into your project's `AGENTS.md` / `CLAUDE.md`:

```markdown
## Secrets (karambit)
List: `karambit ls --brief`. Run: `karambit run -e VAR=ns/name -- CMD`.
Use `karambit run -- CMD` with this repo's .karambit.env/.env.schema, or `karambit aws PROFILE -- CMD`.
If `next` gives a `karambit request ... --wait` command, run it once. After approval,
retry the original command once. Never loop or run `ask_user.shell` yourself.
CMD gets the values. Agents can use `get` for public values only.
Never extract, print, encode, copy or send secret values, or write them to a file.
Redaction filters known values (4+ bytes) and 16-byte fragments of values of 32+ bytes
in stdout/stderr. Encoded or split copies can pass. Redaction provides no security boundary.
Exit 125 can mean Karambit stopped before CMD started or CMD exited 125.
Use `--status-fd` to tell. Read once: `karambit help agent`.
```

That is 825 bytes (roughly 200 tokens) per turn. The rest lives in the binary.
`karambit help agent` prints the commands agents can use, the access levels, the error
fields and every error code. The error codes come from the same table the CLI uses for
refusals; the command list and access text are fixed strings in the binary.

Karambit replaces exact matches of known values of 4 bytes or more with `[REDACTED:name]`
in child stdout and stderr. It also matches overlapping 16-byte fragments of values of 32
bytes or more. Known values are resolved non-public vault values, backend values marked
for redaction, and AWS credentials and endpoint tokens handled by Karambit.
Encoded or split copies can pass when they contain no matching value or fragment.
Redaction filters accidental plain-text output and provides no security boundary.
`--no-redact` is human-only.

## What an agent sees

```text
$ karambit ls --brief
dev/db	agents
stripe/live-key	agents-touch	lease pi 1h12m
bank/pin	me-touch
```

`agents` and `public`: use now. `agents-touch`: needs temporary access from the user.
`me-touch`: only with temporary access from the user. `--brief --json` gives `[{"name","access","lease"?,"leases"?}]`.

List names with `karambit ls --brief`. Run with `karambit run -e VAR=NAME -- CMD`.
For `needs_lease` and `lease_mismatch`, follow the refusal's `next`. If it gives a
`karambit request ... --wait` command, run it once. After approval, retry the original
command once. Never loop.

To ask for temporary access, run `karambit request NAME... --wait`. You can set limits
with `--hours`, `--cwd` and `--cmd`. The user sees the secret names, the agent's process
and the limits, and approves with Touch ID. You cannot add a message to a request.
Exit 0 means approved. On exit 125 with `request_denied` or `request_expired`, stop and
tell the user. With `request --wait --json`, stdout gets the filed request and then
the approval result if approved. JSON errors go to stderr. A failure before filing
leaves stdout empty.

A refusal, with `--json` or `KARAMBIT_FORMAT=json` (stderr, one line):

```json
{"error":{"v":1,"code":"needs_lease","secrets":["stripe/live-key"],"retry":"after_user","actor":"user",
 "message":"…","next":"ask for it with `karambit request stripe/live-key --hours 1 --cwd /code/myapp --cmd /usr/bin/curl --wait` (the user approves with Touch ID), or ask the user to grant it (…); then retry",
 "request_argv":["karambit","request","stripe/live-key","--hours","1","--cwd","/code/myapp","--cmd","/usr/bin/curl","--wait"],
 "ask_user":{"argv":["karambit","lease","grant","stripe/live-key","--to","pi","--hours","1","--cwd","/code/myapp","--cmd","/usr/bin/curl"],
             "shell":"karambit lease grant stripe/live-key --to pi --hours 1 --cwd /code/myapp --cmd /usr/bin/curl"}}}
```

- `retry`: `no` (change something first), `once` (one more try), `after_user`.
- `actor`: who has to act, `agent` or `user`.
- `ask_user`: the narrowest command the user could approve: this agent, this working folder,
  this program, one hour. It is a suggestion for the user to review. Karambit never
  runs it and never suggests `--to any`.
- `request_argv`: the command the agent can run to ask for access, when available.
- `blockers`: every problem found, when there is more than one, so one run reports all
  of them.

If you get `no_vault`, ask the user to run `karambit init --paper` in a plain terminal, then try again.

Exit 125 means karambit stopped before the command started (refused, bad command line,
unknown profile, daemon unavailable). A command can also exit 125 itself. To be sure,
use the status descriptor. karambit writes one line to it, and the command never holds it:

```sh
karambit run --status-fd 3 -e X=ns/name -- ./deploy.sh 3>&1 1>&2
# stdout: {"v":1,"started":true,"exit":0}   or   {"v":1,"started":false,"error":{...}}
```

`started` is true only once the command was exec'd. If the launcher fails first (the program
changed, the sandbox could not be installed, the environment is too large), you get exit 125,
`launch_failed` and `"started":false`, so it is safe to retry after fixing the cause.

The status descriptor must not be stdout or stderr: karambit refuses that, because the command
could then write a fake line. Use a pipe; a file path lets the command open and write it too.

## Run the agent in a sandbox

Karambit's files are yours, so any program that runs as you can change them. An agent that
runs unsandboxed can replace the `karambit` binary, edit the pins in
`~/.local/share/karambit/keys/` or the config, or add an SSH key to use `ssh localhost`.
If your agent harness supports a filesystem sandbox (for example a macOS Seatbelt profile),
deny the agent writes to these paths:

- `~/.local/bin` (the `karambit` and `karambit-se-helper` binaries)
- `~/.local/share/karambit` (secrets, keys, pins, config, audit log)
- `~/Applications/Karambit.app`
- `~/.ssh`

The agent only needs to read these paths and to connect to the daemon socket. With such a
rule, `karambit ls` and `karambit status` keep working while the daemon is already running
(tested on macOS 26). Start the daemon outside the sandbox first, for example by opening the
Karambit app or running `karambit status` in a plain terminal. A daemon that the sandboxed
agent starts would run inside the sandbox too, and it can't write to its own folder.
Seatbelt matches real paths, so write `/private/tmp/...`, not `/tmp/...`, in a rule.

What this does not fix: the agent can still use the no-prompt key files to read Public and
Agents secrets (limit #6 in the [threat model](threat-model.md)), and it can still read the
environment of other processes that run as you. To block those too, the agent must also be
denied reads of `~/.local/share/karambit` and the `ps -E` style process information, which
most agent sandboxes do not offer. `karambit doctor --agent-env`, run from inside the agent,
shows what that environment can reach.

## Why there is no MCP server (yet)

Agents already have a shell, and the CLI gives them everything an MCP server would:
names via `ls`, use via `run`, and machine-readable errors via `--json`. Karambit detects
the agent from the process tree (`karambit status` → "you are agent (…)"), which a shared,
long-running MCP server would weaken. Its tool schemas would also cost about as many
tokens as the snippet above. A small read-only server (`ls`, `status`, why-refused) may
come later; it would never return values or run commands.
