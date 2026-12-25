---
name: Bug report
about: Report a reproducible failure
---

Do not post security vulnerabilities here; follow
[SECURITY.md](https://github.com/theinfosecguy/volhint/blob/main/SECURITY.md).
Use synthetic fixtures. Raw Docker/Compose output can contain credentials;
redact sensitive service names, image names, paths, and volume names too.

## Reproduce

Include the command, exit status, and smallest synthetic input that triggers it.
Say whether you used real Docker or offline fixtures.

## Expected and observed behavior

Describe what should happen and what actually happened.

## Environment and checks

Include the Volhint version, operating system, and Docker/Compose versions when
relevant. For source builds, include the Rust version. List checks actually run.
