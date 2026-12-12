# How to cut a release

This page is for maintainers. A release is made by `.github/workflows/release.yml`. What the
installer checks, and what it does not prove, is in the
[threat model](threat-model.md#release-installer-and-updater).

1. **Choose the version and open a pull request.** On a new branch, run:

   ```sh
   scripts/bump-version.sh X.Y.Z
   ```

   The script sets the version in `crates/core/Cargo.toml`, `crates/cli/Cargo.toml` (also the
   version of the `karambit-core` dependency there), `app/src-tauri/Cargo.toml`,
   `app/src-tauri/tauri.conf.json` and the three Karambit packages in `Cargo.lock`. It changes no
   other file. It refuses the same version, a lower version (unless you add `--allow-downgrade`),
   and a tree where these places do not hold the same version. If a step fails, it restores the
   files. At the end it checks `Cargo.lock` with `cargo metadata --locked --offline`. It does not
   commit, tag or push. Then move the `[Unreleased]` entries of `CHANGELOG.md` under the new
   version, commit, open a pull request and merge it.
2. **Rehearse (optional; recommended for the first release).** In GitHub, go to Actions, then
   Release, then Run workflow, on `main`. The workflow builds and checks the files and keeps them as
   the artifact `release-files`. It makes no attestation and no release.
3. **Tag the merged commit on `main`.**

   ```sh
   git tag vX.Y.Z <commit>
   git push origin vX.Y.Z
   ```

   The workflow fails unless the tag equals `v` and the crate version, and the commit is on `main`.
4. **Wait for the draft release, then check it.** It holds three files:
   `karambit-X.Y.Z-macos-arm64.tar.gz`, `SHA256SUMS` and `karambit-install.sh`. Download them and run:

   ```sh
   gh attestation verify karambit-X.Y.Z-macos-arm64.tar.gz --repo AmazingCarbon/karambit \
     --signer-workflow AmazingCarbon/karambit/.github/workflows/release.yml \
     --source-ref refs/tags/vX.Y.Z
   shasum -a 256 -c SHA256SUMS
   ```

5. **Publish the draft by hand.** Do not mark it as a pre-release, and keep it as the latest
   release. The one-line install command and `karambit update` read `releases/latest`. That address
   skips drafts and pre-releases.
6. **Test the published release.** Test each case on its own Mac:
   - A Mac with no Karambit: run the one-line command from the [README](../README.md#install).
     Then run `karambit init --paper`.
   - A Mac with an install made before `karambit update` existed (for example 0.1.0): run the same
     one-line command again. It is the update. Expect a Touch ID prompt for the pin staging. Then
     run `karambit helper pin`.
   - A Mac whose install has `karambit update`: run `karambit update --check`, then
     `karambit update`. Expect the same Touch ID prompt. Then run `karambit helper pin`.
7. **If a release is bad,** delete it, or mark it as a pre-release so that `latest` moves back to
   the previous release. Fix the problem and cut a new version. Do not replace files in a published
   release: their attestations and the checksum would no longer match what users checked.

## Notes

- A re-run for the same tag fails while a draft release for that tag exists. Delete the old draft first.
- Restrict who can create `v*` tags (a repository tag ruleset). A person who can push such a tag
  can make an attested release.
- The release builds are ad-hoc signed and are not notarized.
