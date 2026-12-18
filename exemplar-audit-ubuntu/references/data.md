# Data

## 1. Files

| File | Holds |
|---|---|
| `config/controls.json` | The STIG controls this skill audits, each with its MITRE STIG text and its checks |
| `config/controls.schema.json` | The JSON Schema (Draft 2020-12) every run validates against |
| `config/review.json` | The STIG controls a person checks by hand, each with its MITRE STIG text and the reason. The script does not read it |

All three ship with the skill. Nothing is downloaded.

## 2. Fields

### 2.1 info

| Field | Value |
|---|---|
| `title` | `Canonical Ubuntu 24.04 LTS STIG` |
| `release` | `Version 1, Release 4` |
| `benchmark_date` | `22 Jan 2026` |

### 2.2 controls

| Field | Value |
|---|---|
| `id` | The rule ID, such as `SV-270714` |
| `gid` | The group ID, such as `V-270714` |
| `rid` | The rule ID with its revision, such as `SV-270714r1134808_rule` |
| `stig_id` | The STIG ID, such as `UBTU-24-300028` |
| `gtitle` | The Security Requirements Guide requirement, such as `SRG-OS-000480-GPOS-00227` |
| `severity` | `high` (CAT I), `medium` (CAT II), or `low` (CAT III) |
| `title` | The requirement, word for word |
| `description` | Why the requirement exists, word for word |
| `check_text` | The manual check from MITRE's STIG, word for word |
| `fix_text` | The fix from MITRE's STIG, word for word |
| `cci` | The Control Correlation Identifiers the rule maps to |
| `nist` | The NIST SP 800-53 controls the rule maps to |
| `requires_package` | Optional. The package the control applies to; when it is not installed, the control is `not_applicable` and no check runs |
| `checks` | One or more checks, each one of the kinds in section 3. Evidence from any check makes the control a finding |

Every field except `requires_package` and `checks` is copied from the MITRE control file of the same rule ID, at tag v1.4.2.

### 2.3 review

`config/review.json` has the same `info`, and its `controls` hold the same fields as section 2.2 without `requires_package` and `checks`, plus:

| Field | Value |
|---|---|
| `reason` | Why the check needs a person's judgment |

## 3. Kinds of check

Each kind is one class in `scripts/classes/`, in the file for its family: `files.py`, `packages.py`, `services.py`, `tools.py`, `settings.py`, `audit.py`, `metadata.py`, `desktop.py`, `kernel.py`, or `accounts.py`. Commands run without a shell, with their arguments fixed in the class; the data supplies only names and paths.

### 3.1 file_lacks

| Field | Value |
|---|---|
| `files` | Absolute paths, globs, or directories to read (section 3.14) |
| `text` | The text that makes a line a finding |

A finding when any line of any file contains `text`, in any letter case, comment lines included, as `grep -i` finds it. A missing path or an unreadable file is an error; a glob that matches nothing reads nothing.

### 3.2 file_contains

| Field | Value |
|---|---|
| `files` | Absolute paths, globs, or directories to read (section 3.14) |
| `pattern` | A Python regular expression, matched against each line |
| `block` | Optional. A Python regular expression for the line that opens a block; only lines inside a block are matched |

A finding when no line of any file matches `pattern`. A missing file has no lines, and a glob or directory that names no file is reported. An unreadable file is an error.

With `block`, a block runs from a line that matches `block` to the next line with `}`, both included, as `awk '/block/,/}/'` prints them. A file can hold several blocks; lines outside every block are not matched.

### 3.3 file_sha256

| Field | Value |
|---|---|
| `file` | The absolute path of the file |
| `sha256` | The expected SHA-256, in lowercase hex |

A finding when the file is missing or its SHA-256 differs.

### 3.4 package_absent and package_present

| Field | Value |
|---|---|
| `package` | The exact package name |

`package_absent` is a finding when the package is installed; `package_present` is a finding when it is not. Packages in the `not-installed` and `config-files` dpkg states are not installed. The package database is read once per run with `dpkg-query`.

### 3.5 service_enabled, service_active, and service_masked

| Field | Value |
|---|---|
| `service` | The systemd unit name |

A finding when `systemctl is-enabled` reports anything but `enabled`, or `systemctl is-active` reports anything but `active`. `service_masked` is a finding when `systemctl is-enabled` reports anything but `masked`, the state `systemctl status` shows as `Loaded: masked`. When systemctl reports no state, as `is-active` does on a machine where systemd is not PID 1, the check is an error.

### 3.6 aide_check

| Field | Value |
|---|---|
| `config` | The absolute path of the AIDE configuration |

Runs `aide -c <config> --check`. A finding when aide exits above 7. Exits 0 to 7 mean the check ran: 1 to 7 report added, removed, or changed files, as the check text's example output "AIDE found differences between database and filesystem!!" shows. The check reads the whole file system and can take minutes.

### 3.7 ufw_active

No fields. Runs `ufw status`. A finding when ufw is not installed, the command fails, or it does not print `Status: active`.

### 3.8 remote_address

| Field | Value |
|---|---|
| `file` | The absolute path of a `key = value` file |
| `key` | The setting that must name another machine |

A finding when the file is missing, no uncommented line sets the key, the value is empty, or the value is not another machine's address. The key matches in any letter case, and the last line that sets it wins. The value is checked in this order:

- **Invalid:** neither an IP address nor an RFC 1123 host name. Digits and dots that do not form an IPv4 address, such as `999.1.1.1`, are invalid.
- **Local:** a loopback or unspecified address, `localhost`, this machine's host name, or an address `hostname -I` lists.

Host names are not resolved, so the check makes no network request.

### 3.9 audit_rule

| Field | Value |
|---|---|
| `rules` | Audit rules in `auditctl` syntax, such as `-w /etc/passwd -p wa -k identity` |

Runs `auditctl -l` once per run. A finding for each rule that no loaded rule covers. A loaded rule covers a required one when both have the same `-a` action, `-w` path, and `-F` and `-C` conditions, the loaded `-p` letters include the required ones, and the loaded `-S` syscalls include the required ones; `-S all`, or no `-S`, includes every syscall. Keys (`-k` and `-F key=`) are ignored, as the check texts allow. Loaded rules that differ only in syscalls count as one, so a rule split over several lines still covers. The unset login ID matches whether it is written `-1`, `4294967295`, or `unset`. On a 32-bit machine, rules with `-F arch=b64` are skipped, as the check texts' notes allow.

`auditctl -l` needs root and the kernel audit system; without them the check is an error. A rule that does not parse stops the run with exit 7.

### 3.10 file_mode, file_owner, file_group, and sticky_bit

| Field | Value |
|---|---|
| `paths` | Absolute paths or globs to select |
| `recurse` | Optional. Also select everything below each directory, as `find` does |
| `type` | Optional. `file` or `directory`, as `find -type f` or `-type d` |
| `names` | Optional. Base-name globs, such as `*.so*`; an entry must match one |
| `exclude_names` | Optional. Base-name globs; an entry that matches one is skipped |
| `user_executable` | Optional. Select only entries the owner may execute, as `find -perm -u=x` |
| `max` | `file_mode` only. The most permissive mode allowed, in octal, such as `0755` |
| `owners` | `file_owner` only. The users allowed to own an entry |
| `groups` | `file_group` only. The groups allowed to group-own an entry |

Entries are read with `lstat`, as `find` and `stat` without `-L` read them: a link is the link itself, and a walk does not follow links into other directories. A walk skips `/proc` and `/sys`. A directory under `recurse` that does not exist is skipped, as `find` skips it; without `recurse`, a missing path is reported missing. A glob that matches nothing selects nothing. An entry that vanishes during a walk is skipped.

- `file_mode` is a finding for each entry with a permission bit outside `max`. `find -perm /022` is `max` `7755`; "0755 or less permissive" is `0755`.
- `file_owner` and `file_group` are findings for each entry whose owner or group is not listed. An ID with no account is shown as its number.
- `sticky_bit` is a finding for each world-writable directory without the sticky bit, as `find -type d -perm -002 ! -perm -1000` lists them.

### 3.11 setting

| Field | Value |
|---|---|
| `files` | Absolute paths, globs, or directories to read (section 3.14) |
| `key` | The keyword, matched in any letter case |
| `equals` | The allowed values, matched in any letter case |
| `min`, `max` | In place of `equals`. The allowed range; the value must be an integer |
| `required` | Optional, `true` by default. With `false`, no line setting the key passes |

A line sets the key when its first word is the key, followed by spaces or `=`, as in `Ciphers aes256-ctr`, `kernel.dmesg_restrict = 1`, or `TMOUT=600`. Lines that start with `#` are comments. Runs of spaces in a value count as one.

A finding for each line whose value is not allowed, once when the lines set different values ("conflicting results" in the check texts), and, when required, once when no line sets the key.

### 3.12 gsettings

| Field | Value |
|---|---|
| `schema` | The GSettings schema, such as `org.gnome.desktop.session` |
| `key` | The key, such as `idle-delay` |
| `equals` | The whole output of `gsettings get`, such as `true` or `['']` |
| `max` | In place of `equals`. The largest value allowed for the last word of the output, such as `600` in `uint32 600` |
| `writable` | In place of `equals`. Whether users may change the key, as `gsettings writable` prints it |

A finding when the output is not allowed, or when gsettings fails, as it does for a schema or key that does not exist. A missing `gsettings` is an error. Run as root, gsettings reads root's settings and the system defaults and locks.

### 3.13 kernel_parameter

| Field | Value |
|---|---|
| `name` | The parameter as `sysctl` names it, such as `kernel.dmesg_restrict` |
| `equals` | The expected value |

Reads the parameter's file under `/proc/sys`, the file `sysctl` reads. A finding when it is missing or its value differs. Runs of spaces and tabs count as one space. Saved values in `/etc/sysctl.d` and its sibling folders are a `setting` check.

### 3.14 Paths, globs, and directories

`file_lacks`, `file_contains`, and `setting` read `files` as `grep -r` reads them. A path with `*`, `?`, or `[` is a glob and names every path it matches, sorted. A directory names every file below it; links to directories are not followed. Any other path names itself. So `/etc/ssh/sshd_config*` reads `sshd_config` and every file in `sshd_config.d`.

### 3.15 blank_password, unique_uid, and account_locked

| Field | Value |
|---|---|
| `file` | `blank_password`: the shadow file, such as `/etc/shadow`. `unique_uid`: the passwd file, such as `/etc/passwd` |
| `shells` | `unique_uid` only. The file that lists login shells, such as `/etc/shells` |
| `user` | `account_locked` only. The account name, such as `root` |

- `blank_password` is a finding for each account whose second field is empty, as `awk -F: '!$2 {print $1}'` lists them. Reading `/etc/shadow` needs root; without it the check is an error.
- `unique_uid` is a finding for each user ID that two or more interactive accounts share, as `awk -F ":" 'list[$3]++{print $1, $3}'` lists them. An account is interactive when its login shell is listed in `shells`; an empty shell field is `/bin/sh`. So `nologin`, `false`, and `sync` accounts are not interactive.
- `account_locked` runs `passwd -S <user>`. A finding when the second word of its output is not `L`. `passwd -S` needs root; when it fails, as it does without root or for an account that does not exist, the check is an error.

## 4. Controls

| Rule ID | STIG ID | Severity | Requires | Checks |
|---|---|---|---|---|
| SV-270645 | UBTU-24-100010 | low | | `package_absent` systemd-timesyncd |
| SV-270646 | UBTU-24-100020 | low | | `package_absent` ntp |
| SV-270647 | UBTU-24-100030 | high | | `package_absent` telnetd |
| SV-270648 | UBTU-24-100040 | high | | `package_absent` rsh-server |
| SV-270649 | UBTU-24-100100 | medium | | `package_present` aide |
| SV-270650 | UBTU-24-100110 | medium | aide | `aide_check` /etc/aide/aide.conf |
| SV-270651 | UBTU-24-100120 | medium | aide | `file_sha256` /etc/aide/aide.conf; `file_contains` `aide` in the AIDE cron script or timer unit |
| SV-270652 | UBTU-24-100130 | medium | | `file_contains` `SILENTREPORTS=no` in /etc/default/aide |
| SV-270653 | UBTU-24-100200 | medium | | `package_present`, `service_enabled`, `service_active` rsyslog |
| SV-270654 | UBTU-24-100300 | medium | | `package_present` ufw |
| SV-270655 | UBTU-24-100310 | medium | | `ufw_active` |
| SV-270656 | UBTU-24-100400 | medium | | `package_present` auditd |
| SV-270657 | UBTU-24-100410 | medium | | `service_enabled`, `service_active` auditd.service |
| SV-270658 | UBTU-24-100450 | low | | `package_present` audispd-plugins; `file_contains` `active = yes` in /etc/audit/plugins.d/au-remote.conf; `remote_address` `remote_server` in /etc/audit/audisp-remote.conf |
| SV-270659 | UBTU-24-100500 | medium | | `package_present` apparmor |
| SV-270660 | UBTU-24-100510 | medium | | `service_enabled`, `service_active` apparmor.service |
| SV-270661 | UBTU-24-100600 | medium | | `package_present` libpam-pwquality |
| SV-270662 | UBTU-24-100650 | medium | | `package_present` sssd, libpam-sss, libnss-sss |
| SV-270663 | UBTU-24-100660 | medium | | `service_enabled`, `service_active` sssd |
| SV-270664 | UBTU-24-100700 | low | | `package_present` chrony |
| SV-270665 | UBTU-24-100800 | high | | `package_present` openssh-server |
| SV-270705 | UBTU-24-300016 | medium | | `setting` `enforcing` 1 in /etc/security/pwquality.conf; `file_contains` a `password requisite pam_pwquality.so` line in /etc/pam.d/common-password whose `retry` is not 0 or above 3 |
| SV-270706 | UBTU-24-300017 | low | | `file_contains` an `auth` line for `pam_faildelay.so` with `delay` 4000000 or more in /etc/pam.d/common-auth |
| SV-270712 | UBTU-24-300026 | high | | `service_masked` ctrl-alt-del.target |
| SV-270713 | UBTU-24-300027 | high | | `blank_password` /etc/shadow |
| SV-270714 | UBTU-24-300028 | high | | `file_lacks` `nullok` in /etc/pam.d/common-password and /etc/pam.d/common-auth |
| SV-270720 | UBTU-24-400000 | medium | | `unique_uid` /etc/passwd, with login shells from /etc/shells |
| SV-270723 | UBTU-24-400060 | medium | | `file_contains` an uncommented `cert_policy` with `ocsp_on` in the `pkcs11_module opensc` block of /etc/pam_pkcs11/pam_pkcs11.conf |
| SV-270724 | UBTU-24-400110 | medium | | `account_locked` root |
| SV-270725 | UBTU-24-400220 | medium | | `file_contains` a `password` line for `pam_unix.so` with `sha512` and `rounds` 100000 or more in /etc/pam.d/common-password |

### 4.1 Applicability

SV-270650 and SV-270651 require aide, because their check text makes them not applicable without AIDE. SV-270652's check text has no such exception, so without AIDE `/etc/default/aide` is missing and the control is a finding.

### 4.2 The AIDE baseline hash

SV-270651's `sha256` is the hash in its check text. The `aide.conf` shipped in the Ubuntu 24.04 aide-common package, version 0.18.6-2ubuntu0.1, has the same SHA-256.

### 4.3 The AIDE schedule

SV-270651 passes its schedule check when a line with `aide`, in any letter case, is in `/etc/cron.daily/dailyaidecheck`, `/etc/systemd/system/dailyaidecheck.timer`, or `/usr/lib/systemd/system/dailyaidecheck.timer`. These are the cron script and timer unit aide-common installs. The check text also accepts any cron file that mentions aide, and lists running timers with systemctl. This check reads the files, so it works without systemd running.

### 4.4 Controls a person checks

These controls are in `config/review.json` and stay out of `config/controls.json`. Their check text ends in a judgment the machine cannot make.

| Rule ID | STIG ID | Severity | Reason |
|---|---|---|---|
| SV-270682 | UBTU-24-200250 | medium | Nothing on the machine marks an account as temporary |
| SV-270719 | UBTU-24-300041 | medium | The firewall's allowed ports, protocols, and services are compared with the site's PPSM CLSA and the PPSM CAL |
| SV-278917 | UBTU-24-700400 | high | Vendor support depends on Canonical's support schedule |

### 4.5 PAM lines

SV-270705, SV-270706, SV-270723, and SV-270725 use `file_contains` patterns that match only uncommented lines, so a line the check text finds commented out never passes. A PAM control field written in brackets, such as `[success=1 default=ignore]`, counts as one field.

- SV-270705 passes a `retry` that is 1, 2, or 3, or not set: the check text makes only 0, above 3, or no line a finding.
- SV-270706 and SV-270725 compare `delay` and `rounds` as whole numbers, so `delay=40000000` passes and `delay=400000` does not.
- SV-270725 needs `rounds` set. Without it, `pam_unix.so` hashes with 5000 rounds, less than the check text's 100000.

## 5. Differences from MITRE's checks

The checks follow each control's `check_text`. Where MITRE's InSpec code for the same control tests something else, this skill follows the check text:

| Rule ID | Check text | MITRE's InSpec code | This skill |
|---|---|---|---|
| SV-270647 | `dpkg -l \| grep telnetd` | `package('telnet-server')`, a name the check text does not use | `telnetd` installed |
| SV-270649 | AIDE installed | AIDE installed, and `aide --check` output | AIDE installed |
| SV-270650 | `aide --check` fails | `aide --check` exits 0, so any changed file fails | aide exits above 7 |
| SV-270651 | SHA-256 of `aide.conf` matches the package | SHA-1 compared with `b5c99edb28d39b84f76a523a15dca80f0d609fee`; the SHA-1 of `aide.conf` in aide-common 0.18.6-2ubuntu0.1 is `fd3617557c77f68ce41da2a7e1907b50c6ca1b08` | The check text's SHA-256 |
| SV-270653 | rsyslog installed, enabled, and active | rsyslog installed | Installed, enabled, and active |
| SV-270655 | `ufw status` reports active | ufw service installed, enabled, and running | `ufw status` |
| SV-270658 | audispd-plugins installed, `active = yes`, and a remote `remote_server` | audispd-plugins installed | All three |
| SV-270659 | `apparmor` package installed | `service('apparmor')` installed | `apparmor` package installed |
| SV-270705 | `enforcing = 1`, and a `password requisite pam_pwquality.so` line whose `retry` is not 0 or above 3 | libpam-pwquality installed, `enforcing` 1, and the line exactly `password requisite pam_pwquality.so retry=3` | `enforcing` 1, and a line with `retry` 1 to 3 or unset (section 4.5) |
| SV-270706 | `pam_faildelay` `delay` 4000000 or more | An `auth required` line with `delay` equal to the `login_prompt_delay` input, 4 seconds (4000000) by default | Any `auth` line for `pam_faildelay.so` with `delay` 4000000 or more |
| SV-270712 | `ctrl-alt-del.target` masked | The unit not enabled and not running | `systemctl is-enabled` reports `masked` |
| SV-270713 | `awk -F: '!$2 {print $1}' /etc/shadow` prints nothing | The same, less the accounts in the `users_allowed_blank_passwords` input, empty by default | Every account; no exceptions |
| SV-270714 | `grep nullok` in both files | `grep -i nullok`, reading `common-auth` twice, so each finding appears twice | Each file read once, any letter case |
| SV-270719 | Firewall rules match the site's PPSM CLSA and the PPSM CAL | ufw active; the rule listing skipped as a manual check | In `config/review.json` (section 4.4); SV-270655 checks that ufw is active |
| SV-270720 | No duplicate UIDs among interactive accounts | No duplicate UIDs among accounts with UID 1000 or more | No duplicate UIDs among accounts whose shell is in `/etc/shells`, UID 0 included |
| SV-270723 | A `cert_policy` line with `ocsp_on` in the `pkcs11_module opensc` block | `cert_policy` anywhere in the file includes `ocsp_on` | Only the `opensc` block, as the check text's `awk` reads it |
| SV-270724 | `passwd -S root` reports `L` | `passwd -S root` reports `L`, and root's hash in `/etc/shadow` starts with `!` or `*` | `passwd -S root` |
| SV-270725 | `sha512` on the `pam_unix.so` line and `rounds` 100000 or more | The line `password [success=1 default=ignore] pam_unix.so obscure sha512 shadow` with `rounds` at least the `password_hash_rounds` input, 5000 by default | Any `password` line for `pam_unix.so` with `sha512` and `rounds` 100000 or more |

MITRE also marks SV-270649 to SV-270665 not applicable inside containers, except SV-270661, and SV-270665 only when openssh-server is not installed. It marks SV-270705, SV-270706, and SV-270723 not applicable inside containers too. The check text has no container exception, and this skill audits the machine it runs on as it is.

## 6. Adding a control

1. Copy its text and tags from the MITRE control file into a new entry in `config/controls.json`, in rule ID order. If its check text ends in a judgment the machine cannot make, put the entry in `config/review.json` instead, with a `reason` and without `checks`, and add it to section 4.4.
2. Write its `checks` with existing kinds that test what its `check_text` tests. Add `requires_package` only when the check text says the control is not applicable without that package.
3. Run `python3 scripts/audit_cli.py run <rule ID>` and compare the result with the manual check in `check_text`, run by hand.

A control no kind can test needs a new kind: a new class in the family file in `scripts/classes/`, an entry in `Auditor.CHECKS` in `auditor.py`, and a `$defs` entry in the schema, referenced from `checks`.
