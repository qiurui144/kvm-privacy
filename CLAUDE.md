# kvm-privacy — AI Working Instructions

Per parent KVM project ([/data/company/project/KVM/CLAUDE.md](https://github.com/qiurui144/KVM/blob/master/CLAUDE.md)) + global ~/.claude/CLAUDE.md.

## Repo scope
Privacy redaction SDK + REST API (PII detection / OCR-driven NV12 redact / fail-closed contract)

## Build environment

**MANDATORY**: All builds run inside the kvm-build-env Docker image. No host
toolchain installation. See `DEVELOP.md` for the docker run incantation.

## Branch + push policy

Per parent KVM CLAUDE.md §git push 策略:
- Default branch `main` — direct push allowed after test passes
- 分支极简: no feature branches; tags only for releases

## License + attribution

This repo: see `LICENSE` at root.
Parent KVM main repo (private) maintains its own license.
