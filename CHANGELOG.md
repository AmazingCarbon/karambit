# Changelog

All notable changes to Karambit are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Folder YOLO: one Touch ID grants up to 7 days of temporary access to a folder's non-public keys,
  including Only me keys and keys added, moved in or given a new value through Karambit.
  Keys keep their access level and encryption at rest. Public keys and output redaction stay unchanged.
- `karambit yolo start FOLDER --to GRANTEE --hours N`, `yolo end FOLDER [--to GRANTEE]` and `yolo ls [--json]`.
  YOLO has one RAM-only record per folder and grantee, separate from a key's 8 temporary accesses.
  It ends on expiry, End, agent blocking or daemon restart, and continues through screen lock.
- App YOLO dialog, folder and key tags, per-agent banners and Status rows with separate End buttons.
  The dialog defaults to 6 hours. A dedicated helper approval names Only me keys and keys added later;
  the upgrade requires the normal helper and daemon re-pin.
- Access requests: `karambit request NAME... [--hours --cwd --cmd --script --uses --wait]` lets a detected
  agent ask for temporary access. `request status|cancel ID` work for the requesting session only. The
  human-only `request ls|approve|deny` and the app badge and dialog show the names, access levels, requester
  and limits that the daemon reads. One Touch ID approves a lease for that agent session, and a request ends
  after 10 minutes. The agent cannot add text and the helper does not change. An agent chooses when a request
  appears, so read the list before you approve.
- Portal-wide temporary access: `karambit lease grant --portal NAME [--account ID[,ID...]]` gives a grantee
  leases on every non-public profile of a signed-in AWS SSO portal, including Only me profiles, with one Touch ID.
  It is a snapshot: profiles that you add or import later are not covered. The CLI and the app list the profiles
  before the prompt. When the names do not fit the prompt, the daemon builds a summary from counts and its own
  records, so read the list first. All or nothing: if one profile cannot get the lease, none does. The app
  has a **Give access** button on a signed-in portal. The helper does not change.
- Several folders in one temporary access: repeat `--cwd` on `karambit lease grant` (at most 8). The limit passes
  when the agent's working folder is under any of them. The Touch ID prompt lists every folder, and a limits
  text that does not fit the prompt is refused, not shortened. `karambit request --cwd` still takes one folder.
  A daemon older than this change refuses a grant with several folders and gives nothing: run
  `karambit daemon stop`. A grant with one folder works with both versions.
- Folder temporary access: `karambit lease grant --folder NAME` gives a grantee leases on every non-public secret
  in a folder, including Only me secrets, with one Touch ID. The daemon makes the list, and a digest binds the
  grant to it. When the names do not fit the prompt, it shows a summary such as `14 secrets in folder deploy`,
  so read the CLI list first. It is a snapshot with limits, not YOLO: a secret added later is not covered.
  All or nothing. `aws/` and `sources/` are refused.
- `install.sh` signs the binaries with the hardened runtime (ad-hoc). A same-user debugger can't attach to the
  daemon, and `DYLD_*` injection is ignored.
- `karambit mv OLD NEW` renames a secret, and `karambit mv OLD/ NEW/` moves a folder. Value, access
  level and backup copy are kept; it is human-only, asks for Touch ID and ends temporary access.
- A secret can hold up to 8 leases, one for each agent or session. A new grant replaces only that
  agent's lease. A use is served by one lease and scopes are never combined. `karambit lease revoke NAME --to AGENT`
  ends one; without `--to` it ends all. The app lists each temporary access with its own End button.
- App: an Edit button for secrets (name, value and access) and "Rename or move" in the folder menu.
- `install.sh` runs a preflight before any build step. It checks Rust (against the minimum version),
  Swift, `codesign`, and Node and npm for the app, and lists every problem with its fix.
  `./install.sh --check` runs only the preflight and builds and writes nothing.
  `./install.sh --help` prints the usage.
- `./install.sh --cli-only` installs the CLI and the helper without the app and without Node.
  It does not build or update the app, so the preflight refuses it when the app is installed:
  the app would stay on the old build while the CLI, the daemon and the helper change.
- `install.sh` and the release installer print the line to add when the bin directory is not on
  `PATH`, for zsh, bash or fish, and the full path of the next command. They do not edit shell files.
- `rust-version = "1.95"` in the three `Cargo.toml` files. The code uses `try_update`, stable since Rust 1.95.
- App: the secret list refreshes by itself every 2 seconds while the window is visible, so changes
  made from the CLI show without a restart. A failed read keeps the last list and retries with back-off.
- A one-command installer, the release asset `karambit-install.sh`. It runs on macOS 13.0 or later on
  Apple Silicon only, needs no Rust, Xcode or Node, and installs to the same places as `install.sh`.
  It never uses `sudo` and never edits shell files. It checks the SHA-256 of the download against
  `SHA256SUMS` from the same release, and, when `gh` is installed and signed in, the build provenance
  (`--require-provenance` stops when it cannot be checked). It also checks the tarball entries and the
  code signatures. It does not prove who made the release. Flags: `--check`, `--cli-only`,
  `--version X`, `--require-provenance`, `--update` and `--uninstall`. Pass a flag after `sh -s --`.
- The short install address `https://karambit.carbonx1.in/install.sh`. The project site redirects it
  to `karambit-install.sh` in the latest release and holds no copy of the script. The strict command
  with no site in the path is `curl --proto '=https' --tlsv1.2 -fsSL
  https://github.com/AmazingCarbon/karambit/releases/latest/download/karambit-install.sh | sh`.
  The short command adds the site host as one more party that can choose which script runs; see the
  [threat model](docs/threat-model.md#release-installer-and-updater).
- Installer output: four numbered steps with one result line for the checksum, the provenance, the
  contents and the signatures, then a final block with the version, the paths, which checks were done
  and the next command (`karambit init --paper` on a first install, `karambit helper pin` after pin
  staging). An error prints the cause and a `fix:` line. The installer refuses an Intel Mac, another
  system, a root user and a macOS older than 13.0, and gives the reason. A failed download gives the
  cause and the fix. Color is used only on a terminal and not with `NO_COLOR`.
- `--uninstall` of the release installer removes the CLI, the helper and the app. It keeps the vault
  and all other data and prints where the data is. It proves that each file is a Karambit file before
  it changes anything, stops the daemon first, refuses while the app is open, and never uses `sudo`.
  When a vault exists, it prints the removed version and the command to install it again. An install
  onto a vault with no installed `karambit` prints `ready` only when `karambit status` finishes. If
  the vault trusts another build, it prints a warning and the fix (`--version X`, then `karambit update`).
  `--help` also shows the direct GitHub command.
- `karambit update` and `karambit update --check` install the latest release, or print one line about it.
  `--version X` and `--require-provenance` pass through to the installer. Both commands are human-only:
  an agent or an SSH caller is refused. `update` runs the installer that is built into the `karambit`
  binary and downloads data only, not a script. There is no automatic update and no background check.
- A release workflow (`.github/workflows/release.yml`). A `v*` tag push builds the files on a
  GitHub-hosted runner, creates build provenance attestations and a draft release that the owner
  publishes by hand. The binaries are ad-hoc signed and are not notarized. See `docs/releasing.md`.
- `install.sh` and the release installer share one activation script, `scripts/activate.sh`, with the
  same pin ordering and the same final output. `./install.sh --dist DIR` writes the release files into `DIR` and installs nothing.
- `scripts/test-install.sh` tests the installer, the packer and the activation script offline.
  CI runs it.

### Fixed

- Secrets keep full-size access labels, folder titles and wrapping filters when the side panel opens.
  At 900 px and below, the panel overlays the list instead of squeezing it.
- App End all temporary access now ends per-key access and YOLO records together in the daemon.
  Its warning includes ancestor YOLOs even when the selected key is not covered. Exact key names
  no longer select same-named folders. Background refresh keeps access dialog drafts unchanged.
  Failed YOLO queries report an error or unknown state instead of hiding active access.
- Key inspectors and secret details show covering YOLO records with scoped End buttons and active
  override explanations, while keeping the stored access level visible.

### Changed

- An Only me + Touch ID AWS SSO profile can be used by an agent that holds temporary access you approved for
  that profile (a lease or an approved request). Without it the refusal is unchanged. This removes the
  earlier rule that such a profile was refused to agents even with a lease.
- App dialogs, navigation, panels, menus and new temporary access rows use subtle entrance motion.
  Background refresh does not replay list, panel or existing access-row entrances. Reduce Motion disables motion.
- Granting a lease to one agent no longer replaces another agent's lease on the same secret.
  `karambit ls --json` and `brief` list every lease (`leases`); `lease` stays as the one that ends first.
- App: the AWS page shows one portal at a time. A rail lists the portals, and the selected portal has its
  own Sign in, Sign out and Import roles buttons and a single signed-out note.
- App: an AWS profile's details and its test result show the stored account name next to the account
  number. Action labels no longer end in an ellipsis.
- App: one **Give access** dialog gives temporary access to one secret, to selected profiles of an AWS portal,
  or to selected secrets of a folder. A picker with a filter, **Select all** and one check box for each AWS
  account or subfolder replaces the whole-portal dialog; the portal button is now **Give access**. A Review
  step shows the exact list, from the daemon when it resolves the grant, before the one Touch ID prompt. A
  grant can have up to 8 folder limits. Grant errors show in the dialog. End all asks first. The Status page
  groups temporary access by agent and by grant, with **End all** for one agent.

## [0.1.0] - 2026-10-29

Alpha. Not independently audited. macOS only for now. See the [threat model](docs/threat-model.md)
for what Karambit does and does not protect.

### Added

- Encrypted local vault. Each secret has its own key, and Secure Enclave keys that cannot be exported
  wrap those keys.
- Four access levels per secret: public, agents, agents with Touch ID, and only me with Touch ID.
- Touch ID for secrets that need it, enforced by the Secure Enclave for unwraps through the helper.
- `karambit run`: starts a program with the secrets it asks for, and redacts exact copies of non-public
  values from its stdout and stderr.
- Leases: temporary agent access, limited by time, folder, command and number of uses. `block` refuses
  agent requests until you unblock.
- AWS profiles, and AWS IAM Identity Center (SSO) sign-in. The AWS CLI and SDKs get credentials through a
  local endpoint.
- Paper backup key, with `karambit recover` and `backup verify`.
- `karambit secure`: moves `.env` files into the vault and writes a `.env.schema` with no values.
  `secure rebuild` puts the original files back.
- `karambit doctor --agent-env`: checks what the current environment can reach, for that run only.
- `karambit call`: one fixed CI build-status request (Jenkins-compatible API). Not a general broker.
- `run --jail`: experimental macOS sandbox. Not a security boundary.
- Desktop app. Copying a value to the clipboard clears it after a set time.
- Hash-chained audit log. Writes are best effort, and the log is not tamper-proof.

[0.1.0]: https://github.com/AmazingCarbon/karambit/releases/tag/v0.1.0
