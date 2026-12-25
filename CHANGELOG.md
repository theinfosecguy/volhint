# Changelog

## 0.2.0 — Unreleased

- Add saved report validation, storage comparisons, and reviewed warning baselines.
- Explain findings with hints at the affected mount.
- Recognize file-backed Compose secrets/configs, local build-only images, and one-off tasks.
- Preserve project/profile/file selection and accept bounded JSON streams.
- Compare Windows host paths, named volume subpaths, and proved inherited storage.
- Check captured anonymous volumes for orphans using project and daemon provenance.
- Add an opt-in exit code for emitted incomplete reports and an explicit Docker executable.
- Use public VH finding codes while accepting earlier CSA report and baseline codes.
- Add SARIF audit output, standalone finding explanations, and a published audit JSON schema.
- Bound Docker commands, captured inputs, report expansion, and process cleanup.
- Preserve Compose path resolution and distinguish missing images from daemon failures.
- Use deployed mount evidence when classifying volume origins.
- Package native Linux, macOS, and Windows executables with documentation and checksums.
- Add native CI tests, Linux Docker lifecycle checks, dependency auditing, and updates.
