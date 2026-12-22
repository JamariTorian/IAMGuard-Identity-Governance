# Evidence provenance

All data in this directory is **synthetic**. Reports were generated locally by the included scripts.

- `synthetic-baseline-audit.json` and `synthetic-post-reconciliation-audit.json`: classic access drift fixture results.
- `v2-demo/`: deterministic JML and approval scenario, pre/post review, ledger hash replay, expiry review, GitHub collaborator fixture review, and HTML dashboard.
- `local-test-results.txt`: test output from the included suite.

The GitHub collaborator query adapter is tested with mocked paginated API responses; it was not executed against a live repository. GitHub Actions workflow is included but remote CI status is not yet verified.
