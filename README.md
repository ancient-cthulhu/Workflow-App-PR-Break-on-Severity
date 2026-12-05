# Severity Gate for the Veracode GitHub Workflow Integration

Adds severity reporting, a consolidated PR comment and an optional severity threshold to the Veracode GitHub Workflow Integration. The Veracode platform policy stays in charge of breaking the build; the severity threshold is an extra, opt-in break on top.

This is an overlay on top of the Veracode GitHub Workflow Integration repo. The files in this repo are placed at the same paths as the integration repo, so you copy them in over the existing files.

Synced with [`veracode/github-actions-integration@f671628`](https://github.com/veracode/github-actions-integration/commit/f671628c48ec6c16a117bb91b8c3d7aa8145fdc8) (2026-12-04).

-----

## How It Works

Each scan breaks the build on its Veracode platform policy when `break_build_policy_findings` is `true`. The overlay leaves that in place:

|Scan        |What breaks the build                                                                                               |
|------------|--------------------------------------------------------------------------------------------------------------------|
|SAST        |The pipeline scan against `policy_name`, as in the stock integration.                                               |
|IaC/Secrets |The `policy_name` policy. The action downloads it (`veracode policy get`) and scans with its IaC rules.             |
|SCA (agent) |The SCA workspace policy. The agent breaks only on rules whose **Build Action (Agent Only)** is **Error**.           |

After each scan a gate step parses the results and:

1. writes a severity table to the job summary,
1. updates its section of one PR comment shared by all three scans,
1. breaks the build only if `break_build_severity_threshold` is set and a finding is at or above it.

With no threshold set, the gate reports and never fails the job. SAST always runs report-only.

The SCA gate reads the agent report the action already produces (`scaResults.txt`, or `scaResults.json` if you enable issues). The IaC gate runs its own scan with the bundled Veracode CLI to a JSON file outside the repo.

### Why the SCA scan doesn't break

`breakBuildOnPolicyFindings: true` only fails the job when the SCA agent exits non-zero, and the agent exits non-zero only when a rule with **Build Action (Agent Only) = Error** is violated. Every rule defaults to **Warning** (exit 0), so with the default settings the scan passes whatever it finds.

To make SCA break on the platform:

1. In the Veracode Platform, open **Policies** and create or copy a custom policy.
1. On its SCA rules (for example **Vulnerability Severity (Agent Only)** or **Component Licenses**), set **Build Action** to **Error**.
1. Assign the policy to the agent workspace: **Scans & Analysis > Software Composition Analysis > Agent-Based Scan > (workspace) > Policy Assignment**.

The workspace is the one your `VERACODE_AGENT_TOKEN` belongs to. A `break_build_severity_threshold` in the `veracode_sca_scan` section gives you a severity break without changing the policy.

### IaC policy

The IaC action evaluates the `policy_name` policy only if that policy has IaC/container rules. Without them the action logs `No matching IaC rules available in policy ...` and scans without a policy, so there is no policy to break on. Add IaC rules to the policy, or set `break_build_severity_threshold` in the `veracode_iac_secrets_scan` section.

-----

## Repository Layout

Copy these into your Veracode integration repo at the same paths.

|Path                                          |Purpose                                                                 |
|----------------------------------------------|------------------------------------------------------------------------|
|`veracode.yml`                                |Documents the optional `break_build_severity_threshold` key per scan type|
|`.github/workflows/veracode-sca-scan.yml`     |SCA workflow with the severity gate step (Linux and Windows)            |
|`.github/workflows/veracode-pipeline-scan.yml`|SAST workflow with the report-only severity gate job                    |
|`.github/workflows/veracode-iac-secrets-scan.yml`|IaC/Secrets workflow with the platform policy and the gate step      |
|`helper/cli/veracode_severity_gate.py`        |The gate parser. Dependency-free, Python 3.8+                           |

-----

## Prerequisites

- The Veracode GitHub Workflow Integration is already installed and the template workflows are present in the target repo.
- The repo already holds the bundled Veracode CLI tarball under `helper/cli/` (shipped with the integration, named `veracode-cli_<version>_linux_x86.tar.gz`). The IaC gate resolves it by glob and runs it, so a version bump does not break the workflow.
- Existing repo secrets are in place and unchanged: `VERACODE_API_ID`, `VERACODE_API_KEY` (used by the IaC CLI scan), and `VERACODE_AGENT_TOKEN` (used by the SCA action).
- Linux runners for the IaC gate, because the bundled CLI is `linux_x86`. On another OS the IaC gate is skipped with a notice, or fails the job if a threshold is set. The SCA gate has a Linux path and a PowerShell path.
- Python 3.8+ on the runner. On Linux the SCA job runs inside `build_packager_image` when one is set, so that image needs `python3`.

No new secrets and no new GitHub Actions variables are required.

-----

## Installation

1. Copy the five files into your integration repo at the paths in [Repository Layout](#repository-layout), overwriting the existing workflow files and merging the `veracode.yml` keys.
1. Confirm `helper/cli/veracode_severity_gate.py` is committed. The workflows already sparse-checkout `helper/cli/*`, so the script ships to the runner with no extra step.
1. Commit and push to the branch your Veracode app dispatches against (usually the integration repo default branch).
1. Trigger a scan (push, PR, or an issue comment such as `Veracode All Scans`) and confirm the new gate step runs.

```bash
git checkout -b severity-gate
git add veracode.yml \
  .github/workflows/veracode-sca-scan.yml \
  .github/workflows/veracode-pipeline-scan.yml \
  .github/workflows/veracode-iac-secrets-scan.yml \
  helper/cli/veracode_severity_gate.py
git commit -m "Add severity gate for SCA and IaC/Secrets scans"
git push -u origin severity-gate
```

-----

## Configuration

The threshold is optional. Leave it unset to let the platform policy decide the build. Set it per scan type to add a severity break:

```yaml
veracode_sca_scan:
  # ...existing keys...
  break_build_severity_threshold: medium

veracode_iac_secrets_scan:
  # ...existing keys...
  break_build_severity_threshold: high
```

|Value                              |Meaning                                                                 |
|-----------------------------------|------------------------------------------------------------------------|
|`critical` / `high` / `medium` / `low` / `info`|Band comparison. `medium` means medium and above.           |
|A CVSS number, for example `7.0`   |Exact CVSS comparison where a finding has a score; band fallback otherwise|

The key is read directly from `veracode.yml` at scan time. It is not passed through the Veracode dispatch payload, because the integration's `user_config` is assembled server-side against a fixed schema and does not forward unknown keys.

-----

## Threshold Resolution

The gate resolves the threshold in this order, first non-empty wins:

|Order|Source                                                  |Use case                                  |
|-----|--------------------------------------------------------|------------------------------------------|
|1    |`break_build_severity_threshold` in the scanned repo's `veracode.yml`|Per-repo override                         |
|2    |`break_build_severity_threshold` in the integration repo's `veracode.yml`|Org default                               |
|3    |`user_config.break_build_severity_threshold` from the dispatch payload|Only if Veracode ever forwards it          |
|4    |`VERACODE_FAIL_SEVERITY` GitHub Actions variable        |Optional UI override                      |
|5    |None: report only, table and comment marked against `medium`|Platform policy decides the build      |

A scanned repo that ships its own `veracode.yml` therefore overrides the org default without touching the workflow. The step log prints `Resolved ... severity threshold: <value> (enforced)`, or `No break_build_severity_threshold set` when it reports only.

-----

## What Gets Gated

**SCA (`--mode sca`)** parses the agent report and gates `Vulnerability` issues by their CVSS severity. `Outdated Library` issues are reported but do not break the build by default. Add `--include-outdated` to gate them too.

**IaC/Secrets (`--mode iac`)** parses the Veracode CLI JSON and gates three categories: IaC misconfigurations (`configs`, status `FAIL` only; `PASS` is ignored), exposed secrets, and dependency vulnerabilities.

Every finding is gated on its effective severity, which is the higher of its explicit label and its CVSS-derived band. A finding labelled `Unknown` or `Negligible` that carries a high CVSS is therefore gated on the score, not the label. A finding with no usable severity signal at all is floored so it never silently passes: secrets floor to `high`, everything else to `medium`.

-----

## Failure Behavior

When a threshold is set, the gate fails closed: a missing or empty results file, malformed JSON, an invalid threshold, a missing CLI or a missing `python3` fails the job with one `::error::` and exit 2, because a configured control that passes on error gives false assurance.

With no threshold set, the same problems become `::warning::` and the step passes; the platform policy and `break_build_on_error` decide the job. Pass `--allow-missing` if you deliberately want a missing input file to count as a pass while enforcing.

-----

## Gate Output

The gate result is surfaced in the job log, the GitHub job summary and the consolidated PR comment.

On every run the gate writes a count table and, when findings meet the threshold, a detail table:

```
## Veracode SCA severity gate

Threshold: medium (fail at this level or higher)

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 4 |
| Medium | 2 |
| Low | 0 |
| Info | 0 |
| Total | 7 |

### 7 finding(s) at or above threshold
| Severity | Category | ID | Finding | Location |
| Critical (9.8) | Vulnerability | 556726105 | CVE-2021-24112: Remote Code Execution (RCE) | System.Drawing.Common 4.7.0 |
...
```

With a threshold set, it then emits `::error::Veracode SCA gate failed: 7 finding(s) at or above 'medium'.` and exits 1. Without one it exits 0.

-----

## Consolidated PR Comment

A single sticky comment per pull request summarizes all three scans. Each scan owns one delimited section (pipeline, SCA, IaC) and updates only its own section, so the three scans build one combined summary even though they run as separate workflows. Each section shows a severity count table and a Passed or Failed verdict against the threshold. The comment is identified by a hidden marker (`<!-- veracode-scan-summary -->`); the first scan to finish creates it with all three sections stubbed, and later scans fill theirs in.

The comment is posted to the scanned repo's PR using `client_payload.token` and `client_payload.pr_number`, both provided by the dispatch. To enable it, the gate step passes `--pr-comment <section>` and sets `GH_TOKEN`, `SCAN_REPO`, `PR_NUMBER`, and optional `RUN_URL` in its environment (already wired in all three workflows). Posting is best-effort: if the token lacks pull-request write, or the run is not a PR, the gate prints a warning and the verdict is unaffected.

Because the three scans run concurrently, two can update the comment at nearly the same moment. The updater re-fetches and retries with small random backoff to absorb this, which covers almost all cases. The SCA and IaC gates break the build only when a threshold is set; the pipeline gate always posts with `--warn-only`, leaving the build to the policy. Remove `--warn-only` in the pipeline workflow to also break SAST on severity.

-----

## Gate Script Reference

`helper/cli/veracode_severity_gate.py` has no third-party dependencies and runs on Python 3.8+.

|Flag                |Required|Description                                                        |
|--------------------|--------|-------------------------------------------------------------------|
|`--mode`            |Yes     |`iac`, `sca` or `pipeline`                                         |
|`--input`           |Yes     |Path to the results file                                           |
|`--threshold`       |No      |`critical|high|medium|low|info` or a CVSS number in [0, 10]. Default `medium`|
|`--include-outdated`|No      |SCA only. Also gate `Outdated Library` issues                      |
|`--warn-only`       |No      |Report but never fail the build; evaluation errors become warnings |
|`--allow-missing`   |No      |Treat a missing input file as a pass instead of failing closed     |

|Exit code|Meaning                                                                  |
|---------|-------------------------------------------------------------------------|
|`0`      |Evaluated successfully, no finding at or above the threshold, or `--warn-only`|
|`1`      |One or more findings at or above the threshold                           |
|`2`      |Could not evaluate (missing/empty/invalid input or invalid threshold). Fails closed unless `--warn-only`.|

Input auto-detection: in `sca` mode a file starting with `{` or `[` is parsed as JSON, otherwise as the agent text report.

-----

## Severity Mapping

CVSS scores map to bands using the standard Veracode banding:

|Band     |CVSS base score|
|---------|---------------|
|Critical |9.0 - 10.0     |
|High     |7.0 - 8.9      |
|Medium   |4.0 - 6.9      |
|Low      |0.1 - 3.9      |
|Info     |0.0 / none / negligible / unknown|

-----

## Security Notes

- No new secrets are introduced. The IaC CLI scan reuses the existing `VERACODE_API_ID` and `VERACODE_API_KEY` via HMAC environment variables.
- The gate script has no network calls, no `subprocess`/shell usage, and no third-party dependencies. The threshold is passed as a single quoted argument and validated, so a hostile `veracode.yml` value cannot execute.
- Finding text is sanitized (newlines and tabs collapsed, leading `::` neutralized, pipes escaped) before it reaches the Markdown summary or the log.
- Scan artifacts (`scaResults.*`, results JSON) are git-ignored and the temp staging directory is removed on step exit.

-----

## Support

This is a community overlay for the Veracode GitHub Workflow Integration and is not officially supported by Veracode. When reporting an issue, include the failing job log (the resolved threshold line and the gate table) and the relevant `veracode.yml` section.
