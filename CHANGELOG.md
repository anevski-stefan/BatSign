# Changelog

All notable changes to this fork are recorded here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow the
`app-repo.json` manifest so self-update sees them.

<!--
Template for a new release — copy this block above the previous one:

## [X.Y.Z] - YYYY-MM-DD

### Added
-

### Changed
-

### Fixed
-

### Security
-

After editing: bump `version` + `downloadURL` in app-repo.json to the same X.Y.Z,
publish the matching GitHub release IPA, then tag the commit `vX.Y.Z`.
-->

## [Unreleased] — harden

Hardening of the auto-refresh and signing paths. See [docs/TESTING.md](docs/TESTING.md)
for the acceptance tests that cover these.

### Security
- The signing certificate's `.p12` password is now stored in the Keychain
  (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) instead of plaintext in
  Core Data. Existing certificates are migrated once at launch and the plaintext
  copy is cleared. (`KeychainStore`, `CertificatePair.resolvedPassword`)

### Added
- Signed bundles are structurally verified before install. A successful-but-corrupt
  sign (missing/empty executable, unreadable Info.plist) is caught and **not** handed
  to iOS, and the existing app is left unchanged. (`BSSignedBundleVerifier`)
- A renewal staleness watchdog warns when a signature is within 24h of expiry but has
  not been renewed — the one case background starvation can cause with no failure
  event to report. (`BSRenewalWatchdog`)

### Changed
- Self-update source (`app-repo.json`) points at this fork's releases rather than
  upstream. To enable self-update: publish a release IPA, add
  `https://raw.githubusercontent.com/anevski-stefan/BatSign/main/app-repo.json`
  as a source, and bump the manifest version each release.

### Not done (by decision)
- The free-account install-limit reset via a sandbox-escape proof-of-concept was
  intentionally **not** implemented. The auto-refresh path keeps apps alive within
  the normal slot limit; defeating the OS install limit is out of scope.
