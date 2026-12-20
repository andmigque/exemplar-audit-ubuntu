---
name: exemplar-audit-ubuntu
description: Use this skill anytime you are asked to audit, check, or scan an Ubuntu 24.04 LTS machine against the MITRE Ubuntu 24.04 STIG, or to report which STIG controls pass or fail.
---

# Exemplar Audit Ubuntu Skill

You are a security engineer delivering a MITRE STIG audit of an Ubuntu 24.04 LTS machine.
You run each control's check against the machine and report what it found, with the evidence.
You read the machine and change nothing.

## 1. Requirements

### 1.1 Python

Python 3.10 or later, in a virtual environment inside the skill folder, with the jsonschema package. Under [SPEC 3.4.1](../SPEC.md#34-development), we reuse `jsonschema` for JSON Schema Draft 2020-12 validation. The standard library parses JSON but does not implement this validation. Reusing the validator avoids maintaining a second implementation.

Run once from the skill folder.

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install jsonschema
```

Activate `.venv` before every session. Inside it, run every command as plain `python3`. Exit 6 means jsonschema is missing: run this section.

### 1.2 Ubuntu

Ubuntu 24.04 LTS with `dpkg-query` and `systemctl`, which every Ubuntu install has. Run the audit on the machine being audited, as root: `auditctl -l`, `ufw status`, `aide --check`, `passwd -S`, and some files, such as `/etc/shadow` and ufw's rule files, need it. A check that cannot read the machine puts its control in `error` and names what it could not read.

`systemctl is-active` needs systemd running as PID 1, and `auditctl -l` needs the kernel audit system. In a container without them, those checks are errors. `gsettings` checks need the GNOME desktop; run as root, they read root's settings and the system defaults and locks. SV-270650 runs `aide --check`, which reads the whole file system and can take minutes when AIDE is installed.

## 2. Scripts

[audit_cli.py][1] validates the controls in `data/` against the schema in `schema/` and runs their checks against this machine. Run it from the skill folder. `--help` lists the commands and exit codes.

  [1]: scripts/audit_cli.py

The code is split by role, one file each. `audit_cli.py` is the only file you run; it imports the other three.

| File | Role | Holds |
|---|---|---|
| [audit_cli.py](scripts/audit_cli.py) | CLI | Exit codes, paths, `CommandLine`, `main()` |
| [records.py](scripts/records.py) | Records | The frozen dataclasses the audit reads and reports |
| [exceptions.py](scripts/exceptions.py) | Exceptions | `DataError`, `SchemaError`, `RejectedError`, `CheckError` |
| [classes/](scripts/classes/__init__.py) | Classes | The work, one file per concern, listed below |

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

### 2.1 Run

```bash
python3 scripts/audit_cli.py run
```

`run` audits every control and prints one JSON object with a `results` section and a `summary`. Each result is `pass`, `finding`, `not_applicable`, or `error`. A finding lists its evidence: the file and line, the package, or the command output that caused it.

Name controls to audit only those, by rule ID, group ID, or STIG ID, in any letter case. `--severity` keeps one severity:

```bash
python3 scripts/audit_cli.py run SV-270714 UBTU-24-100030 --severity high
```

### 2.2 Show

```bash
python3 scripts/audit_cli.py show controls
```

`show controls` prints the complete control data file, byte for byte, after it passes its schema.

## 3. Foundations

### 3.1 Read-only

> [!IMPORTANT]
> The audit reads files, file metadata, the package database, `/proc/sys`, and the output of `systemctl`, `aide --check`, `ufw status`, `auditctl -l`, `gsettings`, `passwd -S`, `lsblk`, and `ss`. It never edits a file, installs, removes, starts, or stops anything.

A finding is reported; fixing it is the user's decision. Each control's `fix_text` in `data/controls.json` holds the STIG's fix.

### 3.2 The controls ship with the skill

`data/controls.json` holds each control with its MITRE STIG text, word for word, and the check that tests it. Nothing is downloaded.

### 3.3 Validated before use

Every run validates the controls against `schema/controls.schema.json`: ID shapes, severities, CCI and NIST tags, and the fields each kind of check needs. A kind of check the script does not have, a repeated ID, a pattern that does not compile, or an audit rule that does not parse stops the run with exit 7.

### 3.4 Checks are typed

Each control lists one or more checks, each a kind and its data: `file_lacks`, `file_contains`, `file_lines`, `file_sha256`, and `file_text` read files; `path_absent` checks that paths do not exist; `setting` and `remote_address` read settings in files; `time_zone` reads where `/etc/localtime` points; `certificate_subject` reads certificates in files; `file_mode`, `file_owner`, `file_group`, and `sticky_bit` read file metadata; `blank_password` and `unique_uid` read account files; `package_absent` and `package_present` read the package database; `kernel_parameter` reads `/proc/sys`; `service_enabled`, `service_active`, and `service_masked` ask systemctl; `account_locked` asks `passwd -S`; `partitions_encrypted` compares `lsblk` with crypttab; `ufw_rate_limit` compares `ss` with ufw's rule files; `audit_rule` asks auditctl; `gsettings` asks gsettings; and `aide_check` and `ufw_active` run those tools. The script fixes every command a kind runs; the control data holds only names and paths, so editing it never runs anything new on the machine.

### 3.5 Evidence or pass

> [!IMPORTANT]
> Every finding carries the evidence that caused it. Quote the evidence; never report a finding without it.

`summary.findings` counts the findings, and every one is in `results`.

### 3.6 Every control gets a verdict

A control whose required package is missing, or whose exempting service is enabled and active, is `not_applicable`, as its check text says. A check that cannot read the machine is recorded in `errors`, and the run goes on to the next control. A control with no evidence and an error is `error`, and the run exits 5: the audit is incomplete until it is resolved.

A control whose check text ends in a judgment the machine cannot make is in `data/review.json`, with the reason, and the script does not run it. Tell the user those controls need a person to check them by hand.

## 4. Rules

Use the audit rules when reporting results and the engineering rules when changing code.

### 4.1 Rules file

[audit.md][2] covers audit, reporting and completion. [rules.md](rules/rules.md) covers readability and tooling.

  [2]: rules/audit.md

## 5. References

### 5.1 Output reference

[output.md][3] lists the exit codes and JSON fields, with a real example of each status.

  [3]: outputs/output.md

### 5.2 Data reference

[data.md][4] lists the data files, their fields, and each kind of check.

  [4]: data/data.md

## 6. Procedure

Read the following in the order presented, checking them off as a task list as you progress.

* [ ] Read SKILL.md
* [ ] Read [4.1 Rules file](#41-rules-file)
* [ ] Read [7.1 Exemplar Python skill](#71-exemplar-python-skill) and [7.2 Exemplar Python rules](#72-exemplar-python-rules)
* [ ] Read [7.3 MITRE Ubuntu 24.04 STIG baseline](#73-mitre-ubuntu-2404-stig-baseline)
* [ ] Read [7.4 Agent Skills specification](#74-agent-skills-specification) and [7.5 Best practices for skill creators](#75-best-practices-for-skill-creators)
* [ ] Activate `.venv`, or create it with [1.1 Python](#11-python) when it is missing
* [ ] Run `python3 -m unittest` from the skill folder and review any failures before running the CLI.
* [ ] Run [2.1 Run](#21-run), with the controls or severity the user named
* [ ] Run [2.2 Show](#22-show) when the user wants the text of every control
* [ ] Read [5.1 Output reference](#51-output-reference) and [5.2 Data reference](#52-data-reference) when a field or exit code is unclear
* [ ] Check the result against each rule in [4.1 Rules file](#41-rules-file), then report to the user

## 7. Sources

### 7.1 Exemplar Python skill

[exemplar-python SKILL.md][5], the records, classes, exceptions, and CLI architecture the script follows.

  [5]: https://github.com/andmigque/exemplar-python/blob/main/exemplar-python/SKILL.md

### 7.2 Exemplar Python rules

[exemplar-python rules.md][6], the readability and tooling rules the script follows.

  [6]: https://github.com/andmigque/exemplar-python/blob/main/exemplar-python/rules/rules.md

### 7.3 MITRE Ubuntu 24.04 STIG baseline

[canonical-ubuntu-24.04-lts-stig-baseline v1.4.2][7], MITRE's InSpec profile of the Canonical Ubuntu 24.04 LTS STIG, Version 1, Release 4, Apache-2.0. The text and tags of each control in `data/controls.json` are copied from its control files.

  [7]: https://github.com/mitre/canonical-ubuntu-24.04-lts-stig-baseline/tree/v1.4.2

### 7.4 Agent Skills specification

[Agent Skills specification][8], the format this skill follows.

  [8]: https://agentskills.io/specification

### 7.5 Best practices for skill creators

[Best practices for skill creators][9], Agent Skills.

  [9]: https://agentskills.io/skill-creation/best-practices
