# CI gate scope: deliberately insecure test data

Insecure-by-design inputs live under exactly two paths. Production gates exclude them by path;
each is scanned on purpose by exactly one workflow that asserts the expected outcome.

| Path | Why it is insecure | Excluded from | Scanned on purpose by |
|---|---|---|---|
| `terraform/fixture` | input for PR #15's autofixer | Phase 5 critical gate (`scripts/phase5_checkov_gate.sh`), repository-wide Checkov scan, Semgrep Terraform scan, Checkov action (`skip_path`) | `iac-security` Gate 4, which expects the **remediated** fixture to pass |
| `tests/fixtures/bad` | input for the graph policies and fixer; fails `graph_security` 6 times by design | repository-wide Checkov scan, Semgrep Terraform scan (it is not under `terraform/`, so the Phase 5 gate never sees it) | `graph-policy-fixer`: asserts exactly 6 failures, then runs `fix_all` on a **copy** |

Rule: new insecure test data goes under one of these paths, or its path is added here and to the exclusions.
