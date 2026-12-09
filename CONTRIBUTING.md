# Contributing to `anchuan-sccii-linux`

Thank you for your interest in contributing! This project welcomes bug reports, hardware compatibility reports (new PIDs under VID `0xABCD`), documentation improvements, and pull requests.

## Development Setup

Requires **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/).

```bash
# Clone and install all runtime extras + dev dependency group
git clone https://github.com/Seintian/anchuan-sccii-linux.git
cd anchuan-sccii-linux
uv sync --all-extras
```

## Quality Gates

Every pull request must pass all local and CI checks:

```bash
uv lock --check
uv run ruff format --check .
uv run ruff check .
uv run mypy src tests tools
uv run pytest -v --cov=anchuan_sccii --cov-fail-under=100
uv build
```

## Commit Style

Follow [Conventional Commits](https://www.conventionalcommits.org/):
- `feat(scope): ...` — new user-facing capability
- `fix(scope): ...` — bug fix
- `refactor(scope): ...` — behavior-preserving code cleanup
- `test(scope): ...` — test additions or improvements
- `docs(scope): ...` — documentation updates
- `ci(scope): ...` / `build(scope): ...` / `chore(scope): ...`

## Privacy & Hardware Captures

- **Never commit** raw USB captures (`*.pcapng`, `*.pcap`, `*.bin`, `*.raw`) or proprietary vendor binaries (`*.exe`, `*.dll`). Both `captures/` and `vendor/` are gitignored.
- Sanitize serial numbers, passwords, PINs, and biometric templates before attaching logs or command outputs to issues.
- Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/Seintian/anchuan-sccii-linux/security/advisories/new) (see [.github/SECURITY.md](.github/SECURITY.md)).
