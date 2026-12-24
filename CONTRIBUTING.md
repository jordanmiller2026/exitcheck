# Contributing

Thanks for your interest in exitcheck.

## Ground rules

- **Zero runtime dependencies.** The standard library is enough; please keep
  it that way so the tool stays trivial to audit and install.
- **Every score deduction needs a printed reason.** No black-box scoring.
- **Network failures are data, not crashes.** Provider errors go into the
  report's `errors` list.
- **Tests must run offline.** Mock all network access.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

## Pull requests

1. Add or update tests for any behaviour change.
2. Update `CHANGELOG.md` under an "Unreleased" heading.
3. Keep the CLI backward compatible: flags and JSON keys are public API.
