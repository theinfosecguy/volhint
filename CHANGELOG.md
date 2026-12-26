# Changelog

## Unreleased

- State that the Rust library is internal to the CLI and has no stability guarantee.
- Write release checksum files with LF on every platform so the Windows entry verifies on macOS and BusyBox.

## 0.2.0 — 2026-12-26

- Add saved report validation, storage comparisons, and reviewed warning baselines.
- Keep other reviewed warnings at a mount when its reviewed drift is resolved.
- Explain findings with hints at the affected mount.
- Recognize file-backed Compose secrets/configs, local build-only images, and one-off tasks.
- Record inline config and environment secret copy intent without retaining their values.
- Preserve project/profile/file selection and accept bounded JSON streams.
- Compare Windows host paths, named volume subpaths, and proved inherited storage.
- Keep direct and inherited bind, secret, and config sources that name Docker Desktop's `/host_mnt` path as written.
- Check captured anonymous volumes for orphans using project and daemon provenance.
- Add an opt-in exit code for emitted incomplete reports and an explicit Docker executable.
- Use public VH finding codes while accepting earlier CSA report and baseline codes.
- Add SARIF audit output, standalone finding explanations, and a published audit JSON schema.
- Locate audit, diff and orphan SARIF results in input files and publish schemas for every JSON output.
- Bound Docker commands, captured inputs, report expansion, and process cleanup.
- Preserve Compose path resolution and distinguish missing images from daemon failures.
- Use deployed mount evidence when classifying volume origins.
- Package native Linux, macOS, and Windows executables with documentation and checksums.
- Check executable platform headers and include Intel macOS and static Linux archives.
- Add native CI tests, Linux Docker lifecycle checks, dependency auditing, and updates.
