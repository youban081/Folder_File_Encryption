# Review and improvement record

[한국어](README.md) | [English](README.en.md) | [日本語](README.ja.md)

This documents the internal review and improvements on 2026-12-04. It used AI-assisted source review and local checks; it is not an independent external security audit or certification.

## Reading order

1. [Initial audit before fixes](reports/01-initial-audit.ko.md)
2. [Security fixes and regression checks](reports/02-remediation.ko.md)
3. [GUI-only optimization](reports/03-optimization.ko.md)

## Current state

CLI and `.evault` support were removed. `.ffen` v1 and `.ffenp` compatibility is retained. Publication preparation restored unit, integration and mutation tests and synthetic fixtures to the repository and CI. Tests are excluded from release executables.

## Evidence and limits

At optimization time, Windows passed 117 checks with GUI features and 94 with core features. The commands below check the current checkout; counts vary by OS because some tests are conditional. Local verification did not include actual Linux/macOS execution, power-loss/disk-fault injection or signing with real certificates. Zero dependency advisories was a point-in-time result.

## Performance measurement

A workload of 2,000 files (2,137,600 bytes) ran three alternating old/new trials. Default test-profile medians fell from 9.642 to 6.535 seconds for encryption (32.2%) and 3.805 to 2.204 seconds for restoration (42.1%). KDF was outside the timer. This was not a release GUI end-to-end benchmark; results depend on hardware and workload.

## Public material and reproduction

Detailed reports are historical Korean-language records. Prefer this guide and Git history for later changes. Real user data, keys, certificates, raw logs and build caches are excluded. Fixtures are synthetic data with a public test password.

## Run checks

After publication preparation, Windows again passed 117 GUI-feature checks and 94 core-feature checks. Formatting, static checks and local documentation links also passed.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --no-default-features --all-targets
cargo test --locked --lib bench_encrypt_2000_small_files -- --ignored --nocapture
```

## Remote CI follow-up

The first remote run exposed Unix catalog lock conflicts and a failing automatic-backup check. The lock guard now explicitly unlocks before closing its file. A regression test retains a duplicate handle while checking release and reacquisition. The earlier 117/94 counts are historical; one test has been added.
