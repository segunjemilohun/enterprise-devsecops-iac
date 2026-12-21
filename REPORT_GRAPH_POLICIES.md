# Cross-Resource Policy & Multi-File IaC Remediation Report

Repository: `enterprise-devsecops-iac` | Branch: `feature/graph-policies-multifile-fixer` | PR #16 (stacked on PR #15) | Cost: **$0.00**

## 1. Summary and scope

PR #15 covered single-resource patterns. This milestone adds what single-resource rules cannot see:

| Deliverable | Where |
|---|---|
| Graph-aware Rego rules G1, G2, G3 with unit tests | `policies/graph_security.rego`, `policies/graph_security*_test.rego` |
| Multi-file, format-preserving fixer with transactional rollback | `terraform_graph_fixer.py` |
| Coordinated `--mode all` orchestrator | `scripts/fix_all.py` |
| tflint gate and local config | `.tflint.hcl`, `terraform_graph_fixer.py` (`run_checks`) |
| CI workflow | `.github/workflows/graph-policy-fixer.yml` |
| Test suites | `tests/py/` (96 tests added; 108 with PR #15's 12) |
| Evidence and defect ledger | `evidence/` (ledger: `evidence/DEFECTS.md`, D9 onward) |

Environment: Ubuntu VM, Terraform 1.16.1, OPA 1.20.1, Conftest 0.69.0, tflint 0.66.0, Python 3 + pytest (`evidence/toolchain_versions.txt`).

## 2. Architecture

```mermaid
flowchart LR
  A["*.tf files (--tf-dir)"] --> B["Scanner: strings, comments, heredocs, braces -> byte offsets"]
  B --> C["Indexer: address -> file, line, byte span; duplicates reported"]
  C --> D["Fixers: S3 SSE companion, open egress"]
  C --> E["Classifier: G1, DB, EBS -> MANUAL + guidance"]
  D --> F["Edits: descending offsets, overlaps rejected"]
  F --> G["Transaction: snapshot -> atomic write -> fmt, init, validate, tflint"]
  G -->|"any check fails"| H["Byte-for-byte restore of every file"]
```

`scripts/fix_all.py` wraps this: stage 1 AppSec report (dry-run), stage 2 PR #15's `terraform_autofixer.py`, stage 3 the graph fixer, with one snapshot, one report and one exit code.

## 3. Graph-aware Rego rules

All rules read the Terraform plan JSON. Cross-resource links come from `configuration.root_module.resources[*].expressions.*.references`, so they follow real references rather than naming conventions.

**G1, privilege-escalation pair.** `deny` when one role's combined Allow statements grant `iam:PassRole` on a wildcard resource and one of `ec2:RunInstances`, `lambda:CreateFunction`, `ecs:RegisterTaskDefinition`. Grants are collected per role across all `aws_iam_role_policy` resources and `aws_iam_policy` attachments, so a pair split across two policies is found while the same two policies on different roles are not. `Deny` statements are ignored. `iam:PassedToService` scoping downgrades the finding. `NotAction` and policies unknown at plan time (`aws_iam_policy_document`) produce a `warn`, never a silent pass.

**G2, unencrypted sink / missing audit trail.** `deny` for: S3 bucket with no `aws_s3_bucket_server_side_encryption_configuration` referencing it (the companion may live in any file), `aws_db_instance` without `storage_encrypted`, `aws_ebs_volume` without `encrypted`, Secrets Manager without a CMK, DynamoDB without SSE. `warn` for S3 buckets with no `aws_s3_bucket_logging` companion and DB instances exporting no logs. Buckets used as another resource's `target_bucket` are exempt from the logging warning (D13).

**G3, over-broad egress.** `deny` on `0.0.0.0/0` or `::/0` with protocol `-1`/`all`, or a 0-65535 port range, across inline `egress` blocks, `aws_security_group_rule` (type egress) and `aws_vpc_security_group_egress_rule`.

Policy assumptions (stated decisions):
- G3 allows internet egress on specific ports (for example 443); only unrestricted egress is flagged.
- G1 requires the PassRole side to be broad; the creation primitive may be on any resource.
- Secrets Manager requires a customer-managed key, which is stricter than the AWS default key.
- Audit-trail findings are `warn`, not `deny`, so they do not block CI by default.

Tests: 45 Rego tests (G1 12, G2 19, G3 14) with positives, safe configs and edge cases; `opa check --strict` is clean. 56 pass in the shared `policies/` directory with PR #15's 11. Plan-shape defects found only against a real plan are D11 to D13.

Result on the intentionally bad fixture (`tests/fixtures/bad`, `conftest ... -n graph_security`): **6 failures, 1 warning**: G1 `aws_iam_role.deployer`; G2 `aws_db_instance.main`, `aws_ebs_volume.scratch`, `aws_s3_bucket.data`; G3 `aws_security_group.open`, `aws_vpc_security_group_egress_rule.all`; warning G2 `aws_db_instance.main` (no log exports). `aws_s3_bucket.logs` is correctly not flagged because its encryption companion links to it. Evidence: `evidence/conftest_bad_all.txt`.

## 4. Multi-file mutation design

- **Scanner** tokenizes strings (including `${}` interpolation and `$${` escapes), `#`, `//` and `/* */` comments, heredocs (`<<EOF`, `<<-EOF`) and braces, and returns **byte offsets**. Unterminated strings, braces and heredocs raise an error instead of guessing.
- **Indexer** maps `type.name` to (file, line, byte span) across every top-level `*.tf` in `--tf-dir`. Duplicate addresses and unparsable files are reported and the tool refuses to apply (exit 2).
- **Edits** are byte-level and format-preserving. They apply in descending offset order so earlier offsets stay valid; overlapping or out-of-range edits are rejected before any file is touched. Inserts at the same offset are merged deterministically.
- **Format fidelity:** generated blocks match `terraform fmt` (value-only replacement keeps `=` alignment; inserted attributes are aligned to the neighbouring `=` column). CRLF files keep CRLF.

Deterministic (AUTO) fixes:

| Finding | Fix |
|---|---|
| S3 bucket with no encryption companion in any file | append `aws_s3_bucket_server_side_encryption_configuration` (AES256) referencing `aws_s3_bucket.<name>.id` |
| Open egress (`-1` or 0-65535 to `0.0.0.0/0`/`::/0`) in inline block, `aws_security_group_rule`, or `aws_vpc_security_group_egress_rule` | replace with the explicit `--egress-profile` allowlist (default `tcp/443`; multi-port profiles clone the rule) |

Always MANUAL, never edited, with guidance in the report:

| Finding | Why |
|---|---|
| G1 `iam:PassRole` + compute creation | the right scope depends on which role and service need it: scope PassRole to role ARNs, add `iam:PassedToService`, split creation into a separate role |
| Unencrypted `aws_db_instance` / `aws_ebs_volume` | flipping the flag forces replacement and would destroy data; snapshot, encrypted copy, restore, cut over |
| `count`/`for_each` resources, mixed open+private CIDR lists, rules that also target security groups or prefix lists, clone-name collisions | tightening would change behaviour that cannot be resolved statically |

## 5. Rollback design and proof

Before writing, the transaction snapshots every top-level `*.tf` and `.terraform.lock.hcl` (bytes and mode). Files are written atomically (temp file + `os.replace`). It then runs `terraform fmt -check -recursive`, `init -backend=false`, `validate` and `tflint --config .tflint.hcl`. Any failure, or any exception mid-write, restores every file byte-for-byte, restores modes, and deletes files the transaction created. A missing `terraform` binary fails closed; a missing `tflint` is reported as `SKIPPED`.

Proof (all in `evidence/`):
- `pytest -k rollback` (`rollback_proof.txt`, `rollback_proof_all.txt`): hash of every file before and after across **two** files; failure of `fmt`, `validate` and `tflint` separately; a write failure after the first file was already written; created-file removal; mode preservation.
- `rollback_real.txt`: the real fixer with a failing `terraform validate` shim; `ROLLED BACK`, then `sha256sum -c` reports `OK` on every `.tf` file.
- Cross-stage: `test_stage3_check_failure_rolls_back_stage2_too` proves that when stage 3's gate fails, files written by stage 2 and a file stage 2 created are also restored.
- `fix_all_rollback.txt`: the same shim against the real `fix_all`. **Limitation:** the failure occurred in stage 2 (PR #15's autofixer validates itself), so this real run shows stage-2 rollback only. The cross-stage proof is the unit test above.

## 6. CI, tflint and `--mode all`

`.tflint.hcl` enables the bundled terraform ruleset (no network). `fix_all.py` and the fixer pass it explicitly with `--config` because `tflint --chdir` only auto-discovers a config inside the target directory (D20). `graph-policy-fixer.yml` pins Terraform 1.16.1, OPA 1.20.1, Conftest 0.69.0 and tflint 0.66.0 to the versions validated locally.

| Job | What it proves | Result |
|---|---|---|
| `OPA, pytest, tflint, fixture expectations` | `opa check --strict`, `opa test`, full `pytest`, tflint on the fixture, and that the bad fixture fails `graph_security` exactly 6 times | green |
| `--mode all end to end on a COPY of the fixture` | Checkov JSON -> PR #15 autofixer -> graph fixer on a copy under `$RUNNER_TEMP`, findings drop, tracked files unchanged (`git diff --exit-code`) | green |

Local end-to-end `fix_all --apply` on a copy of the bad fixture (`evidence/fix_all_apply.txt`, `fix_all_diff.txt`, `conftest_after_fix_all.txt`): exit 0, 9 findings (AUTO 3, MANUAL 5, SKIPPED 1). PR #15's stage added S3 encryption for `aws_s3_bucket.data`; the graph fixer detected that companion and added no duplicate, then tightened both egress rules in `network.tf`. `graph_security` failures: **6 before, 3 after** (the 3 remaining are the deliberately MANUAL G1, DB and EBS findings). The second run is idempotent (`fixer_second_run.txt`). The apply passes `fmt`, `init`, `validate` and `tflint` (`fixer_report.json`).

Other checks on this PR: gitleaks passed on this PR's commit range; the Phase 6 Semgrep severity gate passed; `Semgrep OSS` passed.

### Red checks on PR #16 that this PR did not cause

`IaC Security Checks` (Phase 5 Critical Checkov Gate) and `gates` (Gate 4) fail on `aws_security_group.web` in PR #15's deliberately insecure `terraform/fixture`. PR #16 is stacked on `iac-autofix-demo`, which holds that fixture; the remediation exists only in the still-open PR #15 head, whose own runs were green on 2026-11-20. PR #16 changes no file under `terraform/`, `policy/` or `security/`, and the same gates fail on the unmodified base branch (`evidence/pr15_baseline_gate.txt`, D27, D28). They are expected to clear when PR #15 merges into `iac-autofix-demo`. The `upload-sarif` error (`Path does not exist: ...results_sarif.sarif`) in the same run has the same cause: the step that writes that file (`Run Checkov Repository Scan`) is skipped after the failed gate (`evidence/ci_step_results.txt`).

Because of those early failures, several steps in the two existing workflows were **skipped** on this PR and therefore did not verify it: `OPA Policy Enforcement`, `Phase 4 Real AWS Plan Policy Gate`, `Phase 5 Negative Security Gate Tests` (IaC Security Pipeline) and `Gate 5 - OPA/Conftest on plan` (iac-security). They test `policy/`, `terraform-policy-test/` and PR #15's fixture, none of which this PR changes. The new policies are verified by the `graph-policy-fixer` workflow, which ran `opa check --strict`, `opa test`, Conftest on the fixture and the full pytest suite.

Also observed and unrelated: `Terraform Drift Detection` and `Terraform Drift Demo` have failed daily on `main` since 2026-11-20/21 (D29).

## 7. Limitations

- Unresolved `aws_iam_policy_document` policies, resources inside `module.*`, `dynamic` blocks and `for_each`/`count` addresses are not resolved (the first is a `warn`; the fixer marks `count`/`for_each` MANUAL).
- The fixer works at text level: variable or multi-line `cidr_blocks` lists are not resolved and produce no finding (D22). The plan-time Rego rule remains the authority.
- The egress allowlist (`tcp/443` by default) is a policy choice, not a derived fact.
- The AppSec stage of `fix_all` is report-only: PR #15's AppSec fixes are delivered as a separate PR through the GitHub API, not as local edits.
- PR #15's `generate_security_pr.py --mode all` was not used (D24): its `--dry-run` is honoured only by the AppSec leg and it opens two uncoordinated PRs. `fix_all.py` is the coordinated replacement; PR #15's code is unchanged.
- The tflint AWS ruleset is not enabled (a verified pinned release could not be confirmed); only the bundled terraform ruleset runs.
- GitHub Actions in the new workflow use major-version tags, not commit SHAs.
- `terraform show -json` writes sensitive values in clear text (D16), so plan files are generated on demand and never committed.
- On the development VM, tflint is a snap and cannot read `/tmp` (D21); demo copies live under `$HOME`.

## 8. Cost statement

**$0.00.** Everything runs locally and on the existing GitHub Actions setup. Tools and licences (verify before redistribution): OPA and Conftest (Apache-2.0), tflint (MPL-2.0), Checkov (Apache-2.0), Semgrep OSS (LGPL-2.1), gitleaks (MIT), pytest (MIT), Terraform (BUSL-1.1, free for this use).

## 9. Defect ledger (D9 onward)

Defects D1 to D8 are in PR #15. Full ledger from `evidence/DEFECTS.md`:

# Defect ledger (continues from D8 in PR #15)

| ID | Found by | Root cause | Fix | Test |
|---|---|---|---|---|
| D9 | conftest output | lowercase action names in G1 message | none yet (cosmetic) | n/a |
| D10 | grep -c G3 returned 0 | G3 heredocs not applied before test run (operator/process) | re-ran blocks in order, added grep verification step | n/a |
| D11 | plan JSON inspection | vpc egress rule plan has no from_port/to_port keys | none needed, undefined evaluates to no match | test_g3_null_ports_with_tcp_not_flagged |
| D12 | conftest: expected 3 warns, got 2 | plan carries enabled_cloudwatch_logs_exports as null; object.get returns null, count(null) is undefined | null-safe log_exports() helper | test_g2_db_null_log_exports_warns |
| D13 | conftest warn on logs bucket | log-sink bucket flagged for missing access logging | log_target() exempts buckets used as target_bucket | test_g2_log_target_bucket_not_warned |
| D14 | git status after commit | commits landed on main instead of the feature branch | moved commits to feature branch, reset local main to origin/main | git diff origin/main..main is empty |
| D15 | git status: tfplan tracked | binary plan file tracked before ignore rule existed | git rm --cached, history squashed, tfplan ignore rule added | git ls-files grep check |
| D16 | grep of plan.json | terraform show -json writes sensitive values (DB password) in clear text | removed literal via manage_master_user_password, plan.json untracked and gitignored, generated by scripts/make_plan.sh | grep -c literal == 0 |
| D17 | tail of DEFECTS.md | ledger append commands pasted repeatedly, D10 triplicated | awk de-dup, add() helper skips existing IDs | ledger reviewed |
| D18 | pytest test_g1_passrole_alone_not_flagged | G1 text classifier counted Resource = "*" as Action = "*" | collect only Action values (ACTION_VALUE_RE) | test_g1_resource_star_is_not_treated_as_action_wildcard |
| D19 | pytest test_success_path_with_shim_persists_changes (dev VM only) | test shimmed terraform but left real tflint on PATH, which ran and failed | shim fixture provides hermetic tflint (TFLINT_RC) | test_tflint_absent_is_reported_as_skipped |
| D20 | tflint --chdir on fixture | fixture lacked terraform required_version (terraform_required_version, exit 2); repo-root .tflint.hcl is not auto-discovered with --chdir | fixture sets required_version; run_checks passes --config explicitly | test_tflint_receives_absolute_config_path |
| D21 | fixer --apply on /tmp copy: tflint FAIL chdir no such file | snap-installed tflint (/snap/bin/tflint) cannot see /tmp (fmt/init/validate in same dir passed); first misdiagnosed as a missing copy | demo copies live under $HOME; transaction rolled back correctly (evidence/fixer_apply.txt) | evidence/rollback_real.txt |
| D22 | design review of G3 fixer | multi-line or variable cidr_blocks cannot be resolved by the text-level fixer | no finding emitted (never guess); plan-time Rego rule still flags it; documented limitation | test_safe_or_unprovable_configs_are_untouched |
| D23 | coverage review fixer vs policy | G2 DB/EBS findings had no disposition in the fixer report (policy flagged, fixer silent) | find_sink_manual: MANUAL with replacement-aware guidance, never edits | test_unencrypted_sink_is_manual_and_never_modified |
| D24 | code review of generate_security_pr.py --mode all (PR #15) | --dry-run is honoured only by the AppSec leg; run_iac builds the autofixer command without --dry-run, commits, pushes and opens a PR; --mode all opens two uncoordinated PRs with no shared report, exit code or rollback | new scripts/fix_all.py: dry-run default, one snapshot across stages, one report/exit code; PR #15 code left unchanged | test_stage3_check_failure_rolls_back_stage2_too, test_autofixer_that_mutates_during_dry_run_is_caught_and_reverted |
| D25 | operator process: commit run before creating fix_all files | workflow and git add referenced files that did not exist; commit aborted, but git push and gh pr create still ran | re-ran creation blocks, verified with ls and pytest count before committing | pytest 108 passed |
| D26 | CI run 45995792957 exit 141 | set -o pipefail with 'terraform version | head -1': head closes the pipe, terraform gets SIGPIPE | removed head pipes from the version printout | graph-policy-fixer CI rerun |
| D29 | gh run list on main | Terraform Drift Detection and Terraform Drift Demo fail daily on main since 2026-11-20/21 (before this PR) | out of scope; recorded as pre-existing | n/a |
| D30 | 'Permission denied' running scripts/make_plan.sh after rebase; stale plan.json produced a false 'after: 6 failures' | script committed as mode 100644 (chmod after git add); rebase checkout restored 644; failed make_plan left a stale copied plan.json that looked valid | git update-index --chmod=+x; workflow calls 'bash scripts/make_plan.sh'; re-measured with a fresh plan (6 -> 3) | git ls-files -s shows 100755; evidence/conftest_after_fix_all.txt |
| D27 | CI: IaC Security Checks fails at Phase 5 Critical Checkov Gate (aws_security_group.web, /fixture/main.tf) | base branch iac-autofix-demo holds PR #15's deliberately insecure terraform/fixture; remediation exists only in the unmerged PR #15 head | not changed by PR #16 (no files under terraform/, policy/, security/); reproduced on the base branch | evidence/pr15_baseline_gate.txt |
| D28 | CI: iac-security gates fails at Gate 4 (aws_security_group.web, aws_s3_bucket.logs) | same insecure fixture; PR #15's path-filtered workflow also triggers on any PR touching policies/ or tests/ | as D27; expected to clear when PR #15 merges into iac-autofix-demo (its head was green on 2026-11-20) | evidence/pr15_baseline_gate.txt |
| D31 | real-tool fix_all rollback run | with a failing terraform validate shim the failure occurred in stage 2 (PR #15 autofixer validates itself), not stage 3, so the real run shows stage-2 rollback only | cross-stage rollback proven at unit level (test_stage3_check_failure_rolls_back_stage2_too); limitation stated in report | evidence/fix_all_rollback.txt |
