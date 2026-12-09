## Summary

<!-- Briefly describe what this PR changes and why. -->

## Verification

- [ ] `uv lock --check`
- [ ] `uv run ruff format --check . && uv run ruff check .`
- [ ] `uv run mypy src tests tools`
- [ ] `uv run pytest -v --cov=anchuan_sccii --cov-fail-under=100`
- [ ] Documentation updated if CLI, protocol, or configuration changed
- [ ] No raw USB captures, credentials, or vendor binaries included
