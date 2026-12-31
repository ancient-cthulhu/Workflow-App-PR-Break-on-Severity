# Severity Gate for the Veracode GitHub Workflow Integration

Adds severity reporting, a consolidated PR comment and an optional severity threshold to the Veracode GitHub Workflow Integration. The Veracode platform policy stays in charge of breaking the build; the severity threshold is an extra, opt-in break on top.

This is an overlay on top of the Veracode GitHub Workflow Integration repo. The files in this repo are placed at the same paths as the integration repo, so you copy them in over the existing files.

Synced with [`veracode/github-actions-integration@f671628`](https://github.com/veracode/github-actions-integration/commit/f671628c48ec6c16a117bb91b8c3d7aa8145fdc8) (2026-12-04).

-----

## How It Works

Each scan breaks the build on its Veracode platform policy when `break_build_policy_findings` is `true`. The overlay leaves that in place:

|Scan        |What breaks the build                                                                                               |
|------------|--------------------------------------------------------------------------------------------------------------------|
|SAST        |The application profile's policy, or `policy` under `veracode_static_scan` when the profile has none.              |
|IaC/Secrets |`policy` under `veracode_iac_secrets_scan`. The action downloads it (`veracode policy get`) and scans with it.      |
|SCA (agent) |The SCA workspace policy. The agent breaks only on rules whose **Build Action (Agent Only)** is **Error**.           |

After each scan a gate step parses the results and:

1. writes a severity table to the job summary,
1. updates its section of one PR comment shared by all three scans,
1. breaks the build only if `break_build_severity_threshold` is set and a finding is at or above it.

With no threshold set, the SCA and IaC gates label their output **Report only** and never fail the job. The SAST gate always runs with `--warn-only`: it marks its section Passed or Failed against its threshold but never fails the job.

The SCA gate reads the agent report the action already produces (`scaResults.txt`, or `scaResults.json` if you enable issues). The IaC gate runs its own scan with the bundled Veracode CLI to a JSON file outside the repo.

### Why the SCA scan doesn't break

`breakBuildOnPolicyFindings: true` only fails the job when the SCA agent exits non-zero, and the agent exits non-zero only when a rule with **Build Action (Agent Only) = Error** is violated. Every rule defaults to **Warning** (exit 0), so with the default settings the scan passes whatever it finds.

To make SCA break on the platform:

1. In the Veracode Platform, open **Policies > Policies** and create a custom policy, or copy a built-in one (built-in policies can't be edited).
1. On its SCA rules (for example **Vulnerability Severity (Agent Only)**, **Component Licenses** or **Component Versions (Agent Only)**), set **Build Action** to **Error**.
1. Assign the policy to the agent workspace: **Scans & Analysis > Software Composition Analysis > Agent-Based Scan > (workspace) > Policy Assignment**. To cover every workspace, set it in **Policies > Policy Settings** and select **Update Existing Workspaces on Save**.

The workspace is the one that holds the agent your `VERACODE_AGENT_TOKEN` belongs to. Linking the workspace's projects to an application profile shows policy violations on the platform, but the build break still comes only from the Build Action. A `break_build_severity_threshold` in the `veracode_sca_scan` section gives you a severity break without changing the policy.

### IaC policy

Since Workflow Integration v2.1.7 the IaC/Secrets scan takes its policy from `policy` in the `veracode_iac_secrets_scan` section of `veracode.yml`. There is no default, so add one:

```yaml
veracode_iac_secrets_scan:
  # ...existing keys...
  policy: "My IaC Policy"
```

- Use a custom policy with only Container/IaC rules. The CLI can't download a policy that also has SCA rules, so `Veracode Recommended Medium + SCA` won't work here.
- The name can't contain `/`, `\` or `+`.
- If the policy can't be used, the action logs `No matching IaC rules available in policy ...` and scans without it. It then only breaks if the CLI output contains its legacy `Policy Passed = false` line.
- A name that doesn't exist fails the **Verify Veracode policy name** step.

Without a policy, set `break_build_severity_threshold` in the same section to break on severity instead.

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

The gate resolves both a repository threshold and an organization ceiling:

|Order|Source                                                  |Role                                      |
|-----|--------------------------------------------------------|------------------------------------------|
|1    |`break_build_severity_threshold` in the scanned repo's `veracode.yml` (or `user_config.break_build_severity_threshold`)|Per-repo threshold (can opt in or tighten the org default, never weaken it)|
|2    |`break_build_severity_threshold` in the integration repo's `veracode.yml` (or `VERACODE_FAIL_SEVERITY` Actions variable)|Org default and enforced ceiling          |
|3    |None: report only, table and comment marked against `medium`|Platform policy decides the build      |

When an org threshold is set, a scanned repo's `veracode.yml` can set a stricter threshold (for example `medium` under an org `high` default), but any weaker value (for example `critical` or `10.0`) is clamped to the org threshold with a warning. The step log prints `Resolved ... severity threshold: <value> (enforced)`, or `No break_build_severity_threshold set` when it reports only.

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

The gate result is surfaced in the job log, the GitHub job summary and the PR comment.

On every run the gate writes a count table and, when findings meet the threshold, a detail table:

```
## Veracode SCA severity gate — FAILED

Threshold **medium** (fail at this level or higher) · 7 finding(s) · 7 at or above threshold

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

With a threshold set, it then emits `::error::Veracode SCA gate failed: 7 finding(s) at or above 'medium'.` and exits 1. Without one the heading reads `Veracode SCA severity report`, there is no PASSED/FAILED verdict, and it exits 0.

-----

## PR Comments

Each scan keeps its own sticky comment on the pull request (pipeline, SCA, IaC), identified by a hidden marker (`<!-- veracode-scan-summary:<scan> -->`). A scan only creates or updates its own comment, so the three workflows never overwrite each other. Each comment shows a severity count table and either a Passed/Failed verdict against the threshold or, with no threshold set, **Report only**.

The comment is posted to the scanned repo's PR using `client_payload.token` and `client_payload.pr_number` from the dispatch; without a PR number the gate looks the PR up from the commit. The Linux gate steps pass `--pr-comment <scan>` and set `GH_TOKEN`, `SCAN_REPO`, `PR_NUMBER`, `HEAD_SHA` and `RUN_URL`. The Windows SCA gate doesn't post a comment. Posting is best-effort: if the token lacks pull-request write, or the run is not a PR, the gate prints a warning and the verdict is unaffected.

The SCA and IaC gates break the build only when a threshold is set; the pipeline gate always posts with `--warn-only`, leaving the build to the policy. Remove `--warn-only` in the pipeline workflow to also break SAST on severity.

-----

## Gate Script Reference

`helper/cli/veracode_severity_gate.py` has no third-party dependencies and runs on Python 3.8+.

|Flag                |Required|Description                                                        |
|--------------------|--------|-------------------------------------------------------------------|
|`--mode`            |Yes     |`iac`, `sca` or `pipeline`                                         |
|`--input`           |Yes     |Path to the results file                                           |
|`--threshold`       |No      |`critical|high|medium|low|info` or a CVSS number in [0, 10]. Default `medium`|
|`--org-threshold`   |No      |Optional org-level ceiling; repository thresholds cannot weaken it |
|`--include-outdated`|No      |SCA only. Also gate `Outdated Library` issues                      |
|`--warn-only`       |No      |Report but never fail the build; evaluation errors become warnings |
|`--report-only`     |No      |`--warn-only`, labelled **Report only** instead of Passed/Failed   |
|`--allow-missing`   |No      |Treat a missing input file as a pass instead of failing closed     |

|Exit code|Meaning                                                                  |
|---------|-------------------------------------------------------------------------|
|`0`      |Evaluated successfully, no finding at or above the threshold, or `--warn-only` / `--report-only`|
|`1`      |One or more findings at or above the threshold                           |
|`2`      |Could not evaluate (missing/empty/invalid input or invalid threshold). Fails closed unless `--warn-only` or `--report-only`.|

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
- The gate script has no `subprocess`/shell usage and no third-party dependencies. Its only network calls go to the HTTPS GitHub API with `GH_TOKEN`: the PR comment, and file-path lookups for source links. The threshold is passed through environment variables and validated against an optional org ceiling (`--org-threshold`), so a hostile `veracode.yml` value in a PR cannot execute or weaken an org gate.
- Finding text is sanitized (ANSI and control characters stripped, newlines and tabs collapsed, leading `::` neutralized, pipes and Markdown link delimiters escaped, and external URLs restricted to valid `http(s)://` targets) before it reaches the Markdown summary, PR comment, or log.
- Workflow actions are pinned to full commit SHAs, and untrusted workflow inputs/payload fields are bound via `env:` blocks rather than inline shell interpolation.
- The IaC gate writes its results JSON to a temp directory under `RUNNER_TEMP`, which is removed on step exit.

-----

## Support

This is a community overlay for the Veracode GitHub Workflow Integration and is not officially supported by Veracode. When reporting an issue, include the failing job log (the resolved threshold line and the gate table) and the relevant `veracode.yml` section.
