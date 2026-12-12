<p align="center">
  <img src="docs/assets/karambit-logo.svg" alt="Karambit logo: a pixel-art karambit knife" width="160">
</p>

<h1 align="center">Karambit</h1>

<p align="center"><strong>Hassle-free secret manager for you and your agents.</strong></p>

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange)
![Platform: macOS first](https://img.shields.io/badge/platform-macOS%20first-lightgrey)

Karambit is alpha software, not independently audited, and macOS only for now.

Karambit is a local-first secrets management layer for you and your AI coding agents. Keep your
secrets in one encrypted vault on your machine, rather than scattered across chat messages, notes
and project files. Manage who can use each secret, grant temporary access, and revoke access from
one place.

You get a CLI (`karambit`) and a desktop app. No cloud service, no account.

Agents can use secrets without you pasting the values into their prompts. Karambit passes a secret
to the program it starts and redacts supported matches from that program's stdout and stderr.
Any agent that can run shell commands can use the CLI. See [Security and limits](#security-and-limits)
for what this protects and what it does not.

<p align="center">
  <img src="docs/assets/screenshots/key-panel.png" alt="Karambit app: the stripe folder with its keys, access levels and temporary access tags, and the side panel of stripe/api-key" width="900">
</p>

> **Read this first.** A program that `karambit run` starts gets the secret value in its environment.
> That program can read, copy or send the value. Redaction does not make the program safe.
> Blocking an agent stops new requests. It cannot take back a secret that a program already has.

## Install

Run this in a plain terminal, not in an agent session:

```sh
curl -fsSL https://karambit.carbonx1.in/install.sh | sh
```

The command downloads the latest release, checks it and installs it. The CLI and the helper go in
`~/.local/bin`. The app goes in `~/Applications`. You need a Mac with Apple Silicon and macOS 13
or later. On an Intel Mac, [build from source](#build-from-source). You do not need Rust, Xcode or
Node. The installer never uses `sudo` and never edits your shell files. If `~/.local/bin` is not on
your `PATH`, it prints the line to add. It always checks the SHA-256 of the download. It also checks
the build provenance when `gh` is signed in, and it checks the tarball paths and the code
signatures. The binaries have an ad hoc signature. They are not notarized. See the
[release installer and updater](docs/threat-model.md#release-installer-and-updater) in the threat
model for what these checks prove.

On a first install, run this next:

```sh
karambit init --paper    # makes the vault and a paper backup key
```

Write the backup key on paper and keep it somewhere safe. Karambit shows it once and asks you to
type it again to confirm. `karambit recover` uses this key if you lose access to your Touch ID keys.
Run `karambit backup verify` now and then to check it against your secrets.
See [backup and recovery limits](docs/reference.md#limits-full-list) before you need them.

**Update.** Run these commands from a plain terminal. Both are human-only: an agent or an SSH
caller is refused.

```sh
karambit update --check    # prints one line: the installed version and the latest release
karambit update            # installs the latest release
```

Running the install command again also updates. There is no automatic update. If the binaries
changed, the installed version asks for Touch ID to trust the new ones before it replaces them.
The update stops the daemon, which ends active temporary access, including YOLO. Afterwards, run
`karambit helper pin` to remove the old binaries from the trusted list.

**Uninstall.** Run this from a plain terminal:

```sh
curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --uninstall
```

It removes the CLI, the helper and the app. It keeps your vault and all other data, and prints
where that data is. It first proves that each file is a Karambit file, and it stops the daemon.
It refuses to run while the app is open. It never uses `sudo`.

If you built Karambit from source and you want to use the vault again, do not uninstall. No release
has the same bytes as your build. When a vault exists, the uninstall also prints the version that it
removed. The vault trusts that build, and a different build cannot open it. To use the vault later,
install that same version (`curl -fsSL https://karambit.carbonx1.in/install.sh | sh -s -- --version X`),
then run `karambit update`. If you install a different build onto a vault with no installed
`karambit`, the installer warns you and prints the same fix.

**Strict command.** This command does not use the project site. It downloads the installer
straight from GitHub. Use it when you want only GitHub between you and the script:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://github.com/AmazingCarbon/karambit/releases/latest/download/karambit-install.sh | sh
```

**Flags.** Put a flag after `sh -s --`, for example `... | sh -s -- --cli-only`.

- `--check`: print the installed version and the latest release. Write nothing.
- `--cli-only`: install the CLI and the helper, not the app. It refuses to run when the app is
  installed: the app would stay on the old build.
- `--version X`: install release `X`, also when it is older than the installed version.
- `--require-provenance`: stop when the build provenance cannot be verified with `gh`.
- `--update`: update what is installed. `karambit update` uses it.
- `--uninstall`: remove Karambit, as above. You cannot combine it with another flag.

See [Install and update](docs/reference.md#install-and-update) for details. `curl` sets no
quarantine attribute, so macOS does not check these binaries with Gatekeeper. A browser download of
the app is quarantined, and macOS blocks it because it is not notarized. Use the installer.

### Build from source

You need git, Rust 1.95 or later, the Xcode command line tools (Swift) and, for the desktop app
only, Node. `npm ci` needs network access. Run `install.sh` from a plain terminal, not from an agent
session. Use this path on an Intel Mac.

```sh
git clone https://github.com/AmazingCarbon/karambit && cd karambit
./install.sh --check     # checks the tools; builds and writes nothing
./install.sh             # installs the CLI in ~/.local/bin and the app in ~/Applications
```

Then run `karambit init --paper`. `install.sh` checks the tools before it builds anything. It lists
every problem with the command that fixes it, and it exits without a change when one is missing.
It reads the minimum Rust version from the `rust-version` field in the `Cargo.toml` files.

To install the CLI and the helper without the app, run `./install.sh --cli-only`. It needs no Node.
It does not build or update the app. So it refuses to run when `~/Applications/Karambit.app` exists:
the installed app would stay on the old build while the CLI, the daemon and the helper change.
Run `./install.sh` instead, or remove the app first. The release installer follows the same rule.

To upgrade a source install, pull and run `./install.sh` again. The Touch ID, daemon and
`karambit helper pin` steps are the same as in Update above. A source install and a release install
can update each other.

Binaries from both paths are ad hoc signed: a source build on your computer, a release build on a
GitHub-hosted runner. They are not notarized.

## Quick start

Store a secret, find it, and use it:

```sh
karambit add stripe/key --access agents-touch  # type the value at a hidden prompt
karambit ls                                   # names and access levels, no values
karambit run -e STRIPE_KEY=stripe/key -- ./deploy.sh
karambit get stripe/key                       # copies to your clipboard; not for agents
```

Replace `./deploy.sh` with the program you want to run. For supported matches in its output,
Karambit shows `[REDACTED:stripe/key]` instead of the value. See [redaction limits](#security-and-limits).

To set up your agent, copy the block in [docs/agents.md](docs/agents.md) into your `AGENTS.md` or
`CLAUDE.md`. The agent can read the command guide with `karambit help agent`.

## Access levels

Each secret has one access level. Set it with `--access` or in the app.

| Access level | `--access` | Agent can use it with `run` | Touch ID |
|---|---|---|---|
| Public (not secret) | `public` | yes, and it is not redacted | no |
| Agents | `agents` | yes | no |
| Agents + Touch ID | `agents-touch` | yes, after you approve | each use, or a lease |
| Only me + Touch ID | `me-touch` | no, except with temporary access you approved | yes |

Public and Agents secrets have no Touch ID. Any program that runs as you can read them without
Karambit. Use a Touch ID access level for important secrets.

- **Temporary access (a lease).** Let an agent use a secret for a limited time. You can also limit
  the command and number of uses. A secret holds one lease per agent, up to 8. A new grant replaces
  only that agent's lease. Repeat `--cwd` to allow up to 8 working folders in one grant.
  See [lease commands and limits](docs/reference.md#leases-daemon).
- **Access requests.** An agent can ask for temporary access with `karambit request`. You see the
  secret names, their access levels, the requesting agent and the limits in the app or with
  `karambit request approve ID`. You approve with one Touch ID. The access is for that agent session
  only. The request expires after 10 minutes. The agent chooses when a request appears, so read the
  list before you approve. See [access requests](docs/reference.md#access-requests).
- **A whole AWS portal.** `karambit lease grant --portal NAME` gives the chosen agent temporary access to
  every non-public profile of a signed-in SSO portal with one Touch ID, including Only me profiles. Add
  `--account ID` for some accounts. It covers the profiles that exist now.
  See [a whole AWS portal](docs/reference.md#a-whole-aws-portal).
- **A whole folder of secrets.** `karambit lease grant --folder deploy --to claude --hours 2 --cwd ~/code/myapp`
  gives the chosen agent temporary access to every non-public secret in the folder with one Touch ID,
  including Only me secrets. The limits of `lease grant` apply. It covers the secrets that exist now, not
  secrets added later. See [a whole folder](docs/reference.md#a-whole-folder).
- **YOLO for a folder.** One Touch ID gives the chosen agent temporary access to non-public keys
  below a folder, including Only me keys. It also covers keys added or moved there later through
  Karambit. Stored access levels and output redaction stay unchanged. YOLO ends on expiry, End,
  agent blocking or daemon restart—not on screen lock. The app defaults to 6 hours; the limit is
  7 days. See [coverage and limits](docs/reference.md#yolo-for-a-folder).
- **Block.** `karambit block --all` refuses new agent requests until you unblock. It does not stop
  running programs or take back secrets they already have.

These rules depend on agent detection, which is not a guarantee. See [Security and limits](#security-and-limits).

## The desktop app

The same vault as the CLI, with secrets masked. The screenshot above uses sample data.

- **Temporary access.** One row per agent, each with its own End button. Up to 8 agents per secret.
- **Temporary access for an AWS portal.** In the AWS view, give an agent access to every profile of a signed-in portal.
- **YOLO for a folder.** Approve temporary access with Touch ID. See when it is active and end it from the app.
- **Block all agents.** Refuse new agent requests until you unblock. This does not stop running programs
  or take back secrets they already have.

## Common tasks

**Keep secrets in order.**
Use names such as `stripe/key` or `deploy/token` to group secrets into folders. Rename a key or move
a folder without copying the values by hand:

```sh
karambit mv stripe/key payments/stripe
karambit mv deploy/ production/
```

A move keeps the value and access level, asks for Touch ID, and ends temporary access on the old
names. Update scripts that use those names. You can also edit names, values and access in the app.
Karambit does not find or remove old copies from chats, notes or other files.

**Choose who can use a secret.**
Change its access level, give an agent temporary access, or end that access:

```sh
karambit policy payments/stripe --access agents-touch
karambit lease grant payments/stripe --to pi --hours 1 --cmd curl
karambit lease revoke payments/stripe --to pi
```

A command limit is not a sandbox. For scripts, use a script pin rather than a bare interpreter.
See [lease commands and limits](docs/reference.md#leases-daemon).

**Use AWS without copying keys into your shell.**
Store access keys or sign in with IAM Identity Center (SSO), then run:

```sh
karambit aws PROFILE -- aws s3 ls
```

The AWS CLI and SDKs get credentials through a local endpoint, not as AWS keys in the environment.
The program still receives the credentials. This applies to `karambit aws` and `karambit run --aws`,
not plain `run -e`. See [AWS setup, SSO and role import](docs/aws.md).

**Move a project's `.env` files into the vault.**
`karambit secure` (alias: `karambit eat`) stores each secret and writes a `.env.schema` with no values.
It also adds `karambit run --` to supported npm scripts, so you can keep using commands such as
`npm run dev`.

```sh
karambit secure --dry-run    # shows names only; agents can run this
karambit eat                 # same as karambit secure
```

`karambit secure rebuild` puts the original files back. See [supported files, scripts and limits](docs/secure.md).

For the fixed CI build-status request, see [fixed tool calls](docs/reference.md#fixed-tool-calls-mode-c).
This is not a general API broker.

## Security and limits

Karambit encrypts each secret with its own key (ChaCha20-Poly1305). Secure Enclave keys that cannot
be exported wrap those keys. Touch ID protects unwraps where required; approved temporary access
can allow use without another prompt. A paper backup key provides a separate recovery path.

The installer signs the binaries with the macOS hardened runtime. In an earlier macOS 26 check this
refused a same-user debugger attach and ignored `DYLD_*` injection; it has not been re-run for every
build. It does not protect every file or process that runs as you.

Keep these limits in mind:

- **The program gets the secret.** It can copy or send it. Other processes that run as you can read
  its environment. End access or block an agent to stop future requests, not to recall released values.
- **Redaction is not a sandbox.** It removes exact copies of non-public values of at least 4 bytes,
  and 16-byte fragments of values of 32 bytes or more, from stdout and stderr. It does not cover
  encoded values, files or network traffic. Public values are not redacted. `run --jail` is experimental;
  do not treat it as a security boundary.
- **Agent detection can be bypassed.** Karambit uses process ancestry, names and environment markers.
  A caller it detects as an agent cannot reveal non-public secrets with `get`, add or remove secrets, relax a policy
  or grant access. It can ask for temporary access; only you can approve it, with Touch ID.
  A caller that evades detection can look like a human. Use Touch ID for important secrets.
- **No-prompt secrets are readable by programs that run as you.** Encryption at rest does not make
  the Public and Agents levels a barrier against those programs.
- **Your account can change Karambit's files.** Config, trust pins and installed binaries are writable
  by your user. If your agent has a filesystem sandbox, [deny writes to these files](docs/agents.md#run-the-agent-in-a-sandbox).
  Keep macOS Remote Login off unless you need it; see the [same-user and SSH limits](docs/threat-model.md#4-same-user-limits).
- **Trust the code you run.** A script pin does not cover its imports or config. Karambit drops
  code-loading environment variables for detected agents, but human runs keep them. See the
  [full limits](docs/reference.md#limits-full-list) before you allow exceptions.
- **Audit is best effort, not tamper-proof.** A process that runs as you can rewrite the log.
  Pass secrets through `-e`, not as command-line values; audit masking cannot catch every form.

Run `karambit doctor --agent-env` from a plain shell and from inside your agent, then compare.
It checks that environment for that run only. A pass is not a safety guarantee.

For details, read the [threat model](docs/threat-model.md) and [full limits](docs/reference.md#limits-full-list).
These cover trust pins, SSH, environment handling, recovery and more.
See [how it works](docs/how-it-works.html) for diagrams, and [AWS session limits](docs/aws.md)
for credentials that can outlive a Karambit grant.

## Roadmap

- **Connect your own secret engine — In development.** Access and manage passwords and secrets
  from one place while they stay in an engine you own, without moving them into the local vault.
  Which management actions work depends on that engine's API and your permissions. Backend
  groundwork exists, but no built-in external-engine connectors ship yet. Writing and rotating
  secrets in an external engine is planned, not implemented.
- **Easier installation, if there is enough interest.** A one-command installer and `karambit update`
  exist. Developer ID signing, notarization and Homebrew are the open part.

Security fixes, local hardening and external-engine connectors belong in OSS. These are plans, not release dates.

## Documentation

| Document | Contents |
|---|---|
| [docs/agents.md](docs/agents.md) | Instructions to copy into your agent's `AGENTS.md` |
| [docs/secure.md](docs/secure.md) | `karambit secure` and the `.env.schema` format |
| [docs/aws.md](docs/aws.md) | AWS profiles, SSO portals, role import |
| [docs/reference.md](docs/reference.md) | All commands, the key model, leases, policy, full limits |
| [docs/threat-model.md](docs/threat-model.md) | What is protected, and what is not |

## Contributing

The code has four parts:

```text
crates/core   Rust: encryption, store, policy, agent detection, redaction, audit
crates/cli    Rust: the karambit command
se-helper/    Swift: Secure Enclave keys and Touch ID (macOS)
app/          Tauri desktop app (plain HTML/JS)
```

Test the code you change with a test-name filter. For example:

```sh
RUST_TEST_THREADS=4 cargo test -p karambit-core --lib lease
```

These tests use software keys; no Secure Enclave or Touch ID is needed.
Open an issue before a large change, and read [CONTRIBUTING.md](CONTRIBUTING.md) first. Report security
problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Project files

- [SECURITY.md](SECURITY.md): how to report a vulnerability privately
- [CONTRIBUTING.md](CONTRIBUTING.md): build, test and pull request rules
- [CHANGELOG.md](CHANGELOG.md): what changed in each version

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
Third-party components, including varlock's @env-spec parser (MIT): [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
