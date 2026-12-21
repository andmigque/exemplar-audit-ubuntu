---
name: exemplar-audit-ubuntu
description: Use this skill anytime you are asked to audit, check, or scan an Ubuntu 24.04 LTS machine against the MITRE Ubuntu 24.04 STIG, or to report which STIG controls pass or fail.
---

# Exemplar Audit Ubuntu Skill

You are a security engineer delivering a MITRE STIG audit of an Ubuntu 24.04 LTS machine.
Report what each automated check found, with its evidence. Identify the controls that need human review separately. Leave the audited machine unchanged.

## 1. Prerequisites

Work from the skill folder that contains `SKILL.md` and `scripts/`. Complete setup once before the audit. Installing packages changes the host, so keep setup separate from the read-only audit.

Choose the setup for your platform, then install the dependency in [1.3](#13-python-dependency). Debian 13 supports development and testing. The audit targets Ubuntu 24.04 LTS.

### 1.1 Debian 13

```bash
sudo apt install python3.13 python3.13-venv
```

```bash
python3.13 -m venv .venv
```

### 1.2 Ubuntu 24.04 LTS

```bash
sudo apt install python3.12 python3.12-venv
```

```bash
python3.12 -m venv .venv
```

### 1.3 Python dependency

`jsonschema` implements JSON Schema Draft 2020-12 validation. Python’s standard library parses JSON but does not validate it against that standard. Reusing the validator follows [SPEC 3.4.1](../SPEC.md#34-development).

```bash
.venv/bin/python -m pip install jsonschema
```

If the package is missing, the CLI exits with status 6. Install it in the existing virtual environment and repeat [2.1](#21-activate-and-test).

### 1.4 Audit host

Run on the Ubuntu 24.04 LTS host with `dpkg-query` and `systemctl` available. Some commands and files require root access. If a check cannot read the host, report what it could not verify alongside any evidence collected for the [same control](#47-every-control-gets-a-verdict).

`systemctl is-active` needs systemd running as PID 1, and `auditctl -l` needs the kernel audit system. In a container without them, those checks are errors. `gsettings` checks need the GNOME desktop; run as root, they read root's settings and the system defaults and locks. SV-270650 runs `aide --check`, which reads the whole file system and can take minutes when AIDE is installed.

## 2. Quick Start

Run every command from the skill folder. Use the interpreter in `.venv` explicitly, including with `sudo`. Run the scripts only after the tests pass.

### 2.1 Activate and test

Activate `.venv` before every session.

```bash
source .venv/bin/activate
```

Run the offline tests from the directory containing this file and `tests/`. The reporting tests use fictional controls and simulated package and service responses. The embedded script examples use filesystem fixtures. Neither requires elevated privileges.

```bash
.venv/bin/python -m unittest
```

Check the test count as well as the exit code. If you see `Ran 0 tests`, change from the repository root to the skill directory and repeat the command. If discovery still finds no tests or a test fails, stop and report the problem.

### 2.2 Show controls

```bash
.venv/bin/python scripts/audit_cli.py show controls
```

This validates and prints [controls.json](data/controls.json) byte for byte. It requires no root privileges and performs no host checks.

### 2.3 Run the audit

```bash
sudo .venv/bin/python scripts/audit_cli.py run
```

`run` audits every automated control and prints one JSON object with a `results` section and a `summary`. Each result is `pass`, `finding`, `not_applicable`, or `error`. A finding lists its evidence: the file and line, the package, or the command output that caused it.

Supply rule IDs, group IDs or STIG IDs to limit the scope. Matching ignores case. Use `--severity` to filter the selection further.

```bash
sudo .venv/bin/python scripts/audit_cli.py run SV-270714 UBTU-24-100030 --severity high
```

## 3. Architecture

Each role has one responsibility. The CLI coordinates the audit, classes perform the work, records carry the data, and exceptions identify failures.

### 3.1 Records

[records.py](scripts/records.py) defines frozen dataclasses for command arguments, control information, evidence, results and summaries. Add data fields here.

### 3.2 Classes

The [classes package](scripts/classes/__init__.py) separates control validation, host access, checks and reporting. Keep each check and its handling of low-level failures in the class responsible for that work.

| File in `classes/` | Holds |
|---|---|
| [controls.py](scripts/classes/controls.py) | `ControlData`, `SchemaValidator`, `ControlSelector` |
| [machine.py](scripts/classes/machine.py) | `Machine`, the one way checks read files, packages, and commands |
| [files.py](scripts/classes/files.py) | `file_lacks`, `file_contains`, `file_sha256`, `file_text`, `path_absent` |
| [packages.py](scripts/classes/packages.py) | `package_absent`, `package_present` |
| [services.py](scripts/classes/services.py) | `service_enabled`, `service_active`, `service_masked` |
| [tools.py](scripts/classes/tools.py) | `aide_check`, `ufw_active` |
| [settings.py](scripts/classes/settings.py) | `remote_address`, `setting`, `time_zone` |
| [audit.py](scripts/classes/audit.py) | `audit_rule` |
| [metadata.py](scripts/classes/metadata.py) | `file_mode`, `file_owner`, `file_group`, `sticky_bit` |
| [desktop.py](scripts/classes/desktop.py) | `gsettings` |
| [kernel.py](scripts/classes/kernel.py) | `kernel_parameter` |
| [accounts.py](scripts/classes/accounts.py) | `blank_password`, `unique_uid`, `account_locked` |
| [storage.py](scripts/classes/storage.py) | `partitions_encrypted` |
| [firewall.py](scripts/classes/firewall.py) | `ufw_rate_limit` |
| [lines.py](scripts/classes/lines.py) | `file_lines` |
| [certificates.py](scripts/classes/certificates.py) | `certificate_subject` |
| [auditor.py](scripts/classes/auditor.py) | The `Check` protocol and `Auditor`, with its `CHECKS` table |

### 3.3 Exceptions

[exceptions.py](scripts/exceptions.py) defines `DataError`, `SchemaError`, `RejectedError` and `CheckError`. The first three describe failures that stop a command. A check failure belongs to the affected result.

### 3.4 CLIs

[audit_cli.py](scripts/audit_cli.py) is the only entry point. `CommandLine` parses arguments. `main()` calls the classes in sequence, writes results to standard output, reports command failures on standard error and returns the exit status.

## 4. Foundations

### 4.1 Never set None

> [!IMPORTANT]
> Never assign `None`.

Follow [engineering rule 1.7.1](rules/rules.md#171-never-assign-none). The [base skill](https://github.com/andmigque/exemplar-python/blob/main/exemplar-python/SKILL.md#41-never-set-none) explains the rationale.

### 4.2 Read-only

> [!IMPORTANT]
> The audit reads files, file metadata, the package database, `/proc/sys`, and the output of `systemctl`, `aide --check`, `ufw status`, `auditctl -l`, `gsettings`, `passwd -S`, `lsblk`, and `ss`. It never edits a file, installs, removes, starts, or stops anything.

A finding is reported; fixing it is the user's decision. Each control's `fix_text` in `data/controls.json` holds the STIG's fix.

### 4.3 The controls ship with the skill

`data/controls.json` holds each control with its MITRE STIG text, word for word, and the check that tests it. Nothing is downloaded.

### 4.4 Validated before use

Every run validates the controls against `schema/controls.schema.json`: ID shapes, severities, CCI and NIST tags, and the fields each kind of check needs. A kind of check the script does not have, a repeated ID, a pattern that does not compile, or an audit rule that does not parse stops the run with exit 7.

### 4.5 Checks are typed

Each control lists one or more checks, each a kind and its data: `file_lacks`, `file_contains`, `file_lines`, `file_sha256`, and `file_text` read files; `path_absent` checks that paths do not exist; `setting` and `remote_address` read settings in files; `time_zone` reads where `/etc/localtime` points; `certificate_subject` reads certificates in files; `file_mode`, `file_owner`, `file_group`, and `sticky_bit` read file metadata; `blank_password` and `unique_uid` read account files; `package_absent` and `package_present` read the package database; `kernel_parameter` reads `/proc/sys`; `service_enabled`, `service_active`, and `service_masked` ask systemctl; `account_locked` asks `passwd -S`; `partitions_encrypted` compares `lsblk` with crypttab; `ufw_rate_limit` compares `ss` with ufw's rule files; `audit_rule` asks auditctl; `gsettings` asks gsettings; and `aide_check` and `ufw_active` run those tools. The script fixes every command a kind runs; the control data holds only names and paths, so editing it never runs anything new on the machine.

### 4.6 Evidence or pass

> [!IMPORTANT]
> Every finding carries the evidence that caused it. Quote the evidence; never report a finding without it.

`summary.findings` counts the findings, and every one is in `results`.

### 4.7 Every control gets a verdict

A control whose required package is missing, or whose exempting service is enabled and active, is `not_applicable`. Give the reason for that exemption.

When a check fails, keep its message in the result's `errors`. If another check establishes a finding, report the finding, all evidence and the failed checks that remain unverified. With no finding evidence, a failed check leaves the control unaudited with status `error`. Only those control verdicts count toward `summary.errors`. See the [completion rules](rules/audit.md#3-completion).

A control whose check text ends in a judgment the machine cannot make is in `data/review.json`, with the reason, and the script does not run it. Tell the user those controls need a person to check them by hand.

## 5. Rules

### 5.1 Engineering rules

[rules.md](rules/rules.md) covers readability and tooling. Apply these rules when changing the implementation.

### 5.2 Audit rules

[audit.md](rules/audit.md) covers scope, validation, findings, completion and failure handling.

### 5.3 Data and output

The [data guide](data/data.md) describes the control files and check types. The [output guide](outputs/output.md) explains the JSON fields, exit codes and example results.

## 6. Procedure

* [ ] Confirm [prerequisites](#1-prerequisites). Complete setup only if needed and authorized.
* [ ] Read the [audit rules](#52-audit-rules) before interpreting results.
* [ ] [Activate the virtual environment and run the tests](#21-activate-and-test). Stop if they fail.
* [ ] For a request to inspect the control definitions, [show controls](#22-show-controls) and return the requested data without auditing the host.
* [ ] For a host audit, [run the audit](#23-run-the-audit) with the requested scope.
* [ ] Check the exit status against the [output guide](outputs/output.md). Follow the [failure rules](rules/audit.md#32-failures) if the command failed.
* [ ] Report the summary, findings with evidence, exemptions and errors. Separate [manual checks](data/review.json) from automated verdicts.
* [ ] For implementation changes, read [Architecture](#3-architecture), the [engineering rules](#51-engineering-rules) and the affected scripts. Check the change against those rules and rerun the tests.

## 7. Evaluation

Use [evals.json](evals/evals.json) to evaluate a person or agent. The cases assess control display and report interpretation. No case requires a host audit.

* [ ] Select a case. Keep `expected_output` and `assertions` private.
* [ ] Start a fresh session with `SKILL.md`, `rules/rules.md`, the case’s `prompt` and its listed `files`.
* [ ] For the control display case, the evaluator runs [2.1](#21-activate-and-test) and makes [2.2](#22-show-controls) available to the participant without exposing the implementation or tests. The two report cases require no commands.
* [ ] Collect the response and compare it with `expected_output`. Record PASS or FAIL for each assertion.
* [ ] Start a fresh session for the next case.

## 8. Sources

### 8.1 Exemplar Python skill

[exemplar-python SKILL.md][5]

  [5]: https://github.com/andmigque/exemplar-python/blob/main/exemplar-python/SKILL.md

### 8.2 Exemplar Python rules

[exemplar-python rules.md][6]

  [6]: https://github.com/andmigque/exemplar-python/blob/main/exemplar-python/rules/rules.md

### 8.3 MITRE Ubuntu 24.04 STIG baseline

[canonical-ubuntu-24.04-lts-stig-baseline v1.4.2][7]

  [7]: https://github.com/mitre/canonical-ubuntu-24.04-lts-stig-baseline/tree/v1.4.2

### 8.4 Agent Skills specification

[Agent Skills specification][8], the format this skill follows.

  [8]: https://agentskills.io/specification

### 8.5 Best practices for skill creators

[Best practices for skill creators][9]

  [9]: https://agentskills.io/skill-creation/best-practices
