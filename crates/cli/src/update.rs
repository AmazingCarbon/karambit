//! `karambit update`: install the latest release with the release installer.
//!
//! The installer script is built into this binary (`scripts/karambit-install.sh`, the same
//! file a release publishes). So the code that checks the download comes from the installed,
//! pinned binary and not from the network. The script downloads the tarball and SHA256SUMS
//! over HTTPS, checks the SHA-256, checks the build provenance with `gh` when gh is available,
//! and checks the signatures. It stages the helper and daemon pins with the installed trusted
//! pair (Touch ID) and only then replaces the binaries.
//!
//! This command is human-only (`fence::Verb::Update`): the fence in `dispatch` runs before
//! `run`. No other command makes a network call for updates. There is no automatic or
//! background update.

use anyhow::Result;
use std::process::{Command, ExitCode};

/// The release installer, the same file a release publishes.
const INSTALLER: &str = include_str!("../../../scripts/karambit-install.sh");

/// Test-only inputs of the installer. `update` never passes them on, so an environment
/// variable cannot point an update at local files.
const TEST_ENV: [&str; 2] = ["KARAMBIT_INSTALL_TEST_RELEASES", "KARAMBIT_INSTALL_TEST_PLATFORM"];

#[derive(clap::Args)]
pub struct UpdateArgs {
    /// Print the installed version and the latest release; change nothing.
    #[arg(long)]
    pub check: bool,
    /// Install release X (for example 0.2.0), also when it is older than the installed version.
    #[arg(long, value_name = "X")]
    pub version: Option<String>,
    /// Stop when the build provenance cannot be verified with gh.
    #[arg(long)]
    pub require_provenance: bool,
}

/// `/bin/sh -c <installer> karambit-install --update ...`. The script validates every value.
fn installer_command(args: &UpdateArgs) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(INSTALLER).arg("karambit-install").arg("--update");
    if args.check { command.arg("--check"); }
    // One argument: a value that starts with `-` cannot be read as another option.
    if let Some(version) = &args.version { command.arg(format!("--version={version}")); }
    if args.require_provenance { command.arg("--require-provenance"); }
    for name in TEST_ENV { command.env_remove(name); }
    command
}

pub fn run(args: &UpdateArgs) -> Result<ExitCode> {
    // Unit tests never start the installer.
    #[cfg(test)]
    {
        let _ = args;
        anyhow::bail!("update does not run the installer in unit tests")
    }
    #[cfg(not(test))]
    {
        use anyhow::Context;
        let status = installer_command(args).status().context("cannot start /bin/sh")?;
        Ok(match status.code() {
            Some(0) => ExitCode::SUCCESS,
            Some(n) => ExitCode::from(n.clamp(1, 255) as u8),
            None => ExitCode::FAILURE,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn args_of(args: &UpdateArgs) -> Vec<String> {
        installer_command(args).get_args().map(|a| a.to_string_lossy().into_owned()).collect()
    }

    fn none() -> UpdateArgs {
        UpdateArgs { check: false, version: None, require_provenance: false }
    }

    #[test]
    fn installer_command_arguments() {
        let base = ["-c", INSTALLER, "karambit-install", "--update"];
        assert_eq!(installer_command(&none()).get_program(), OsStr::new("/bin/sh"));
        assert_eq!(args_of(&none()), base);

        let check = args_of(&UpdateArgs { check: true, ..none() });
        assert_eq!(check.last().map(String::as_str), Some("--check"));
        assert_eq!(check[..4], base);

        let version = args_of(&UpdateArgs { version: Some("0.2.0".into()), ..none() });
        assert_eq!(version.iter().filter(|a| *a == "--version=0.2.0").count(), 1);
        assert!(!version.iter().any(|a| a == "--version" || a == "0.2.0"));

        let hostile = args_of(&UpdateArgs { version: Some("--cli-only".into()), ..none() });
        assert!(hostile.iter().any(|a| a == "--version=--cli-only"));
        assert!(!hostile.iter().any(|a| a == "--cli-only"));

        let provenance = args_of(&UpdateArgs { require_provenance: true, ..none() });
        assert!(provenance.iter().any(|a| a == "--require-provenance"));
    }

    #[test]
    fn installer_command_removes_the_test_only_environment() {
        let command = installer_command(&none());
        let envs: Vec<_> = command.get_envs().collect();
        for name in TEST_ENV {
            assert!(envs.contains(&(OsStr::new(name), None)), "{name} is not removed");
        }
    }

    #[test]
    fn embedded_installer_is_the_release_script() {
        assert!(INSTALLER.starts_with("#!/bin/sh"));
        assert!(INSTALLER.ends_with("\n{ main \"$@\"; }\n"));
        assert!(INSTALLER.contains("--update)"));
        for name in TEST_ENV {
            assert!(INSTALLER.contains(name), "{name} is not in the installer");
        }
    }

    #[test]
    fn run_never_starts_the_installer_in_unit_tests() {
        let error = run(&none()).unwrap_err();
        assert!(!error.to_string().contains("is human-only"), "{error}");
    }
}
