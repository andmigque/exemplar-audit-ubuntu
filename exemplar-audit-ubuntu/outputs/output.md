# Output

## 1. Exit codes

A control can have a finding even when a second check failed. Read each result's `errors` before describing what the audit verified.

| Exit | `status` | Meaning |
|------|----------|---------|
| 0 | `ok` | Every selected control passed or is not applicable, or the document was shown |
| 1 | `finding` | At least one selected control found something, and every control was audited |
| 2 | — | Invalid arguments; usage on standard error, no JSON |
| 4 | `rejected` | An ID matches no control, or the selection holds no control |
| 5 | `failed` | The control data or schema is missing or unreadable, or a control ended in `error` |
| 6 | `failed` | jsonschema is not installed; run SKILL.md section 1.3 |
| 7 | `invalid` | The control data fails its schema, repeats an ID, or holds a pattern that does not compile; nothing audited |

Exit 5 wins over exit 1: a run with a finding and a control in `error` exits 5, because the audit is incomplete. `rejected`, `failed`, and `invalid` carry `error`, which also goes to standard error. `show` prints the data file itself on exit 0 and a JSON report on every other exit.

## 2. Fields

### 2.1 Info

`info` holds the `title`, `release`, and `benchmark_date` of the STIG the controls come from.

### 2.2 Selected

`selected` lists the rule IDs in scope, in data file order.

### 2.3 Results

Each attempted control has one result, in the same order as `selected`.

- `id`: the rule ID, such as `SV-270714`.
- `stig_id`: the STIG ID, such as `UBTU-24-300028`.
- `severity`: `high` (CAT I), `medium` (CAT II), or `low` (CAT III).
- `title`: the control's requirement, word for word.
- `cci`, `nist`: the CCIs and NIST SP 800-53 controls the rule maps to.
- `status`:
  - `pass`: every check ran and found nothing.
  - `finding`: at least one check found something. This holds even when another check of the control could not run.
  - `not_applicable`: the package the control requires is not installed, or the service that exempts it is enabled and active.
  - `error`: no check found anything, and at least one could not run.
- `evidence`: one entry per cause, each with `source` and `text`. Empty on `pass` and `error`. On `not_applicable`, the required package and its state, or the systemctl commands that report the exempting service `enabled` and `active`. On `finding`:
  - `file_lacks`: `source` is `file:line`, and `text` is that line.
  - `file_contains`: `source` is each file, and `text` is `missing` or the pattern no line matches; or `source` is a glob or directory, and `text` is `no file matches`.
  - `file_sha256`: `source` is the file, and `text` is its hash and the expected one, or `missing`.
  - `file_text`: `source` is the file, and `text` is `missing` or the first word that differs from the expected text.
  - `path_absent`: `source` is each path that exists, and `text` is `exists`.
  - `package_absent`, `package_present`: `source` is `dpkg-query`, and `text` is the package and its dpkg state.
  - `service_enabled`, `service_active`, `service_masked`: `source` is the systemctl command, and `text` is the state it reported.
  - `aide_check`, `ufw_active`: `source` is the command, and `text` is its exit status and first or last line of output.
  - `remote_address`: `source` is the file, and `text` is `missing`, that the key is not set, or the value and why it fails.
  - `audit_rule`: `source` is `auditctl -l`, and `text` names the required rule no loaded rule matches.
  - `file_mode`, `file_owner`, `file_group`, `sticky_bit`: `source` is each entry, and `text` is its mode, owner, or group and what was expected, or `missing`.
  - `setting`: `source` is `file:line` and `text` is that line; or `source` is the files, and `text` says the key is not set or lists the conflicting values.
  - `time_zone`: `source` is the link, and `text` is its target and time zone, `missing`, or that it is not a link.
  - `gsettings`: `source` is the gsettings command, and `text` is its output, or its exit status and first line of error.
  - `kernel_parameter`: `source` is the parameter's file under `/proc/sys`, and `text` is its value and the expected one, or that it is missing.
  - `blank_password`: `source` is `file:line`, and `text` names the account with a blank password.
  - `unique_uid`: `source` is the passwd file, and `text` is the shared user ID and the interactive accounts that share it.
  - `account_locked`: `source` is the passwd command, and `text` is the line it printed.
  - `partitions_encrypted`: `source` is `lsblk --json --paths`, and `text` names a partition, its file system and mount points, and the crypttab it is missing from.
  - `ufw_rate_limit`: `source` is the ufw rule file for the IP version, and `text` names the listening TCP port and its address, which no limit or deny rule covers.
  - `file_lines`: `source` is `file:line` and `text` is that line; or `source` is the files, and `text` is `no line matches` and the `select` expression.
  - `certificate_subject`: `source` is the paths, and `text` says how many certificates were read and that no subject matches the expression.
- `errors` contains messages for failed checks or an applicability decision that could not be made. Include every message with the affected control. For a finding, quote all evidence and explain which checks remain unverified.

### 2.4 Summary

`summary.count` counts attempted controls. Add `passed`, `findings`, `not_applicable` and `errors` to get that total. Only control verdicts of `error` contribute to `summary.errors`. A finding with two failed checks adds one to `findings` and zero to `errors`.

### 2.5 Order

An unreadable catalog or schema stops the command before selection with exit 5. Report the diagnostic. There are no `selected`, `results` or `summary` fields. A `rejected` report stops before `selected`, and an `invalid` report has no `info`.

A summary confirms that the run attempted every selected control. On [exit 0](#32-ok), each passed or was exempt. On [exit 1](#31-finding), report the findings and any unverified checks. On [exit 5 with results](#35-failed), the audit is incomplete. Preserve separate findings and mark each control with an `error` verdict as unaudited.

## 3. Examples

Every value is from a real run on an Ubuntu 24.04 container without systemd as PID 1.

### 3.1 finding

```bash
sudo .venv/bin/python scripts/audit_cli.py run SV-270647 SV-270650 SV-270653 SV-270714
```

One control of each status this machine produces: SV-270647 passes, SV-270650 is not applicable without AIDE, SV-270653 is a finding with one check that could not run, and SV-270714 is a finding.

```json
{
  "status": "finding",
  "command": "run",
  "info": {
    "title": "Canonical Ubuntu 24.04 LTS STIG",
    "release": "Version 1, Release 4",
    "benchmark_date": "22 Jan 2026"
  },
  "selected": [
    "SV-270647",
    "SV-270650",
    "SV-270653",
    "SV-270714"
  ],
  "results": [
    {
      "id": "SV-270647",
      "stig_id": "UBTU-24-100030",
      "severity": "high",
      "title": "Ubuntu 24.04 LTS must not have the telnet package installed.",
      "cci": [
        "CCI-000381",
        "CCI-000197"
      ],
      "nist": [
        "CM-7 a",
        "IA-5 (1) (c)"
      ],
      "status": "pass",
      "evidence": [],
      "errors": []
    },
    {
      "id": "SV-270650",
      "stig_id": "UBTU-24-100110",
      "severity": "medium",
      "title": "Ubuntu 24.04 LTS must configure AIDE to perform file integrity checking on the file system if installed.",
      "cci": [
        "CCI-002696"
      ],
      "nist": [
        "SI-6 a"
      ],
      "status": "not_applicable",
      "evidence": [
        {
          "source": "dpkg-query",
          "text": "aide not-installed"
        }
      ],
      "errors": []
    },
    {
      "id": "SV-270653",
      "stig_id": "UBTU-24-100200",
      "severity": "medium",
      "title": "Ubuntu 24.04 LTS must be configured to preserve log records from failure events.",
      "cci": [
        "CCI-000366",
        "CCI-000154",
        "CCI-001851",
        "CCI-001665"
      ],
      "nist": [
        "CM-6 b",
        "AU-6 (4)",
        "AU-4 (1)",
        "SC-24"
      ],
      "status": "finding",
      "evidence": [
        {
          "source": "dpkg-query",
          "text": "rsyslog not-installed"
        },
        {
          "source": "systemctl is-enabled rsyslog",
          "text": "not-found"
        }
      ],
      "errors": [
        "systemctl is-active rsyslog reported no state: System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down"
      ]
    },
    {
      "id": "SV-270714",
      "stig_id": "UBTU-24-300028",
      "severity": "high",
      "title": "Ubuntu 24.04 LTS must not allow accounts configured in Pluggable Authentication Modules (PAM) with blank or null passwords.",
      "cci": [
        "CCI-000366"
      ],
      "nist": [
        "CM-6 b"
      ],
      "status": "finding",
      "evidence": [
        {
          "source": "/etc/pam.d/common-auth:17",
          "text": "auth\t[success=1 default=ignore]\tpam_unix.so nullok"
        }
      ],
      "errors": []
    }
  ],
  "summary": {
    "count": 4,
    "passed": 1,
    "findings": 2,
    "not_applicable": 1,
    "errors": 0
  }
}
```

### 3.2 ok

```bash
sudo .venv/bin/python scripts/audit_cli.py run SV-270647
```

```json
{
  "status": "ok",
  "command": "run",
  "info": {
    "title": "Canonical Ubuntu 24.04 LTS STIG",
    "release": "Version 1, Release 4",
    "benchmark_date": "22 Jan 2026"
  },
  "selected": [
    "SV-270647"
  ],
  "results": [
    {
      "id": "SV-270647",
      "stig_id": "UBTU-24-100030",
      "severity": "high",
      "title": "Ubuntu 24.04 LTS must not have the telnet package installed.",
      "cci": [
        "CCI-000381",
        "CCI-000197"
      ],
      "nist": [
        "CM-7 a",
        "IA-5 (1) (c)"
      ],
      "status": "pass",
      "evidence": [],
      "errors": []
    }
  ],
  "summary": {
    "count": 1,
    "passed": 1,
    "findings": 0,
    "not_applicable": 0,
    "errors": 0
  }
}
```

### 3.3 usage

```bash
sudo .venv/bin/python scripts/audit_cli.py run --severity extreme
```

Exit 2, standard error only:

```text
usage: audit_cli.py run [-h] [--severity {high,medium,low}] [ids ...]
audit_cli.py run: error: argument --severity: invalid choice: 'extreme' (choose from 'high', 'medium', 'low')
```

### 3.4 rejected

```bash
sudo .venv/bin/python scripts/audit_cli.py run SV-999999
```

```json
{
  "status": "rejected",
  "command": "run",
  "info": {
    "title": "Canonical Ubuntu 24.04 LTS STIG",
    "release": "Version 1, Release 4",
    "benchmark_date": "22 Jan 2026"
  },
  "error": "No control has the ID SV-999999"
}
```

### 3.5 failed

```bash
sudo .venv/bin/python scripts/audit_cli.py run SV-270647 SV-270714
```

From a run with `dpkg-query` missing from the path. SV-270647 ends in `error`; SV-270714 is still audited:

```json
{
  "status": "failed",
  "command": "run",
  "info": {
    "title": "Canonical Ubuntu 24.04 LTS STIG",
    "release": "Version 1, Release 4",
    "benchmark_date": "22 Jan 2026"
  },
  "selected": [
    "SV-270647",
    "SV-270714"
  ],
  "results": [
    {
      "id": "SV-270647",
      "stig_id": "UBTU-24-100030",
      "severity": "high",
      "title": "Ubuntu 24.04 LTS must not have the telnet package installed.",
      "cci": [
        "CCI-000381",
        "CCI-000197"
      ],
      "nist": [
        "CM-7 a",
        "IA-5 (1) (c)"
      ],
      "status": "error",
      "evidence": [],
      "errors": [
        "Cannot run dpkg-query: [Errno 2] No such file or directory: 'dpkg-query'"
      ]
    },
    {
      "id": "SV-270714",
      "stig_id": "UBTU-24-300028",
      "severity": "high",
      "title": "Ubuntu 24.04 LTS must not allow accounts configured in Pluggable Authentication Modules (PAM) with blank or null passwords.",
      "cci": [
        "CCI-000366"
      ],
      "nist": [
        "CM-6 b"
      ],
      "status": "finding",
      "evidence": [
        {
          "source": "/etc/pam.d/common-auth:17",
          "text": "auth\t[success=1 default=ignore]\tpam_unix.so nullok"
        }
      ],
      "errors": []
    }
  ],
  "summary": {
    "count": 2,
    "passed": 0,
    "findings": 1,
    "not_applicable": 0,
    "errors": 1
  },
  "error": "1 control could not be audited"
}
```

### 3.6 invalid

From a data file whose first control has `check` in place of `checks`:

```json
{
  "status": "invalid",
  "command": "run",
  "error": "controls.json has 2 schema violations: controls.0: 'checks' is a required property; controls.0: Additional properties are not allowed ('check' was unexpected)"
}
```

### 3.7 missing dependency

```json
{
  "status": "failed",
  "error": "jsonschema is missing (No module named 'jsonschema'). From the skill folder, run: .venv/bin/python -m pip install jsonschema"
}
```
