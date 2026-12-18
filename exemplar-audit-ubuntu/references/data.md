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

Each kind is one class in `scripts/classes/`, in the file for its family: `files.py`, `packages.py`, `services.py`, `tools.py`, `settings.py`, `audit.py`, `metadata.py`, `desktop.py`, or `kernel.py`. Commands run without a shell, with their arguments fixed in the class; the data supplies only names and paths.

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

A finding when no line of any file matches `pattern`. A missing file has no lines, and a glob or directory that names no file is reported. An unreadable file is an error.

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

### 3.5 service_enabled and service_active

| Field | Value |
|---|---|
| `service` | The systemd unit name |

A finding when `systemctl is-enabled` reports anything but `enabled`, or `systemctl is-active` reports anything but `active`. When systemctl reports no state, as `is-active` does on a machine where systemd is not PID 1, the check is an error.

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
| SV-270666 | UBTU-24-100810 | high | | `service_enabled`, `service_active` ssh |
| SV-270672 | UBTU-24-100900 | medium | | `package_present` opensc-pkcs11 |
| SV-270673 | UBTU-24-100910 | medium | | `package_present` libpam-pkcs11 |
| SV-270674 | UBTU-24-101000 | medium | | `package_present` vlock |
| SV-270675 | UBTU-24-102000 | high | | `file_contains` `password_pbkdf2 root grub.pbkdf2.` in /boot/grub/grub.cfg |
| SV-270683 | UBTU-24-200260 | medium | | `setting` INACTIVE 1 to 35 in /etc/default/useradd |
| SV-270690 | UBTU-24-200610 | low | | `file_contains` `pam_faillock.so` in /etc/pam.d/common-auth; `file_contains` `silent` and `audit`, `setting` deny at most 3, fail_interval at most 900, unlock_time 0 in /etc/security/faillock.conf |
| SV-270692 | UBTU-24-200650 | medium | gdm3 | `setting` banner-message-enable true in /etc/gdm3/greeter.dconf-defaults |
| SV-270693 | UBTU-24-200660 | medium | gdm3 | `file_contains` the DOD banner as banner-message-text in /etc/gdm3/greeter.dconf-defaults |
| SV-270704 | UBTU-24-300014 | medium | | `setting` dictcheck 1 in /etc/security/pwquality.conf |
| SV-270714 | UBTU-24-300028 | high | | `file_lacks` `nullok` in /etc/pam.d/common-password and /etc/pam.d/common-auth |
| SV-270726 | UBTU-24-400260 | medium | | `setting` `ucredit` at most -1 in /etc/security/pwquality.conf |
| SV-270727 | UBTU-24-400270 | medium | | `setting` `lcredit` at most -1 in /etc/security/pwquality.conf |
| SV-270728 | UBTU-24-400280 | medium | | `setting` `dcredit` at most -1 in /etc/security/pwquality.conf |
| SV-270729 | UBTU-24-400290 | medium | | `setting` `difok` at least 8 in /etc/security/pwquality.conf |
| SV-270730 | UBTU-24-400300 | medium | | `setting` `PASS_MIN_DAYS` at least 1 in /etc/login.defs |
| SV-270731 | UBTU-24-400310 | medium | | `setting` `PASS_MAX_DAYS` 1 to 60 in /etc/login.defs |
| SV-270732 | UBTU-24-400320 | medium | | `setting` `minlen` at least 15 in /etc/security/pwquality.conf |
| SV-270733 | UBTU-24-400330 | medium | | `setting` `ocredit` at most -1 in /etc/security/pwquality.conf |
| SV-270735 | UBTU-24-400360 | medium | | `file_contains` `services` with `pam`, `pam_cert_auth = True`, and `certificate_verification` with `ca_cert` in /etc/sssd/sssd.conf |
| SV-270736 | UBTU-24-400370 | high | | `file_contains` `ldap_user_certificate=userCertificate;binary` in /etc/sssd/sssd.conf |
| SV-270800 | UBTU-24-900290 | medium | | `audit_rule` /usr/bin/gpasswd execution |
| SV-270801 | UBTU-24-900300 | medium | | `audit_rule` /usr/bin/chage execution |
| SV-270802 | UBTU-24-900310 | medium | | `audit_rule` /usr/sbin/usermod execution |
| SV-270803 | UBTU-24-900320 | medium | | `audit_rule` /usr/bin/crontab execution |
| SV-270804 | UBTU-24-900330 | medium | | `audit_rule` /usr/sbin/pam_timestamp_check execution |
| SV-270805 | UBTU-24-900340 | medium | | `audit_rule` init_module and finit_module, b32 and b64 |
| SV-270806 | UBTU-24-900350 | medium | | `audit_rule` delete_module, b32 and b64 |
| SV-270807 | UBTU-24-900510 | medium | | `audit_rule` `-w /etc/sudoers -p wa` |
| SV-270808 | UBTU-24-900520 | medium | | `audit_rule` `-w /etc/sudoers.d -p wa` |
| SV-270809 | UBTU-24-900540 | medium | | `audit_rule` unlink, unlinkat, rename, renameat, and rmdir, b32 and b64 |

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
| SV-278917 | UBTU-24-700400 | high | Vendor support depends on Canonical's support schedule |

### 4.5 The graphical logon

SV-270692 and SV-270693 require gdm3. Their check text makes them not applicable without a graphical user interface, and the file they read, `/etc/gdm3/greeter.dconf-defaults`, ships with gdm3.

### 4.6 The DOD banner

SV-270693's pattern is the banner in its check text. Where the check text writes `\s+` between paragraphs, the pattern accepts spaces or the two characters `\n`, as the fix text writes them; the rest must match exactly. The value may be in single or double quotes, and the line must start with `banner-message-text=`, as the check text's `grep ^banner-message-text` requires.

### 4.7 The password lifetime

SV-270731's check text calls a `PASS_MAX_DAYS` value "less than 60" a finding, while its title and fix require a 60-day maximum. This skill follows the title and fix: a value from 1 to 60 passes. `-1`, which turns the limit off, and `0` are findings.

### 4.8 SSSD sections

SV-270735's check text reads the line after `[sssd]` and `[pam]` with `grep -A 1`. This skill finds each line anywhere in `/etc/sssd/sssd.conf`: a `services` line that lists `pam`, `pam_cert_auth = True` in any letter case, and a `certificate_verification` line that lists `ca_cert`. SSSD sets `services` only in `[sssd]` and `pam_cert_auth` only in `[pam]`. SV-270735 and SV-270736 read only `sssd.conf`, as their check texts do, not `/etc/sssd/conf.d`. The file is readable only by root.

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
| SV-270666 | `ssh` enabled and active | `sshd.service` running | `ssh` enabled and active |
| SV-270672 | `opensc-pkcs11` installed | `opensc` installed, and not applicable unless the `smart_card_enabled` input is set | `opensc-pkcs11` installed |
| SV-270683 | `INACTIVE` above 0 and at most 35 | `INACTIVE` from 0 to 35 | 1 to 35 |
| SV-270690 | `pam_faillock.so` in `common-auth`, and five options in `faillock.conf` | The five options only | `common-auth` and the five options |
| SV-270692 | Uncommented `banner-message-enable=true`; not applicable without a GUI | Any line with `banner-message-enable = true`, commented lines included; skipped when `which Xorg` fails | Uncommented line; requires gdm3 |
| SV-270693 | The banner text in `banner-message-text` | `banner-message-enable=true` in `/etc/dconf/db/local.d/*`, and no banner text; not applicable when `/usr/share/xsessions` is missing | The banner text; requires gdm3 |
| SV-270714 | `grep nullok` in both files | `grep -i nullok`, reading `common-auth` twice, so each finding appears twice | Each file read once, any letter case |
| SV-270726, SV-270727, SV-270728 | The credit is set and at most -1 | Set exactly once and below 0 | Every line at most -1, and the lines agree |
| SV-270729 | `difok` at least 8 in `pwquality.conf` | Also greps `/etc/security/pwquality.conf/*.conf`, a path that cannot exist, and fails when set more than once | `pwquality.conf`; every line at least 8, and the lines agree |
| SV-270730 | `PASS_MIN_DAYS` less than 1 is a finding | `PASS_MIN_DAYS` at most the input, so 0 passes | At least 1 |
| SV-270731 | `PASS_MAX_DAYS` less than 60 is a finding (section 4.7) | At most the input, 60, so -1 passes | 1 to 60 |
| SV-270733 | `ocredit` greater than -1 is a finding | Set exactly once and at most 0, so 0 passes | Every line at most -1, and the lines agree |
| SV-270735 | `pam` in `services`, `pam_cert_auth = True`, `certificate_verification` with `ca` | Not applicable in containers and when the `pki_disabled` input is set; reads the file as INI, with `ca_cert` in a `domain/` section | The three lines anywhere in the file (section 4.8) |
| SV-270736 | `grep -i ldap_user_certificate` | Not applicable in containers; the value `userCertificate;binary` in that letter case | The line, in any letter case |
| SV-270800 to SV-270809 | The rules in the check text; the `-k` key is arbitrary | Not applicable in containers; each rule's key must match the profile's `audit_rule_keynames` input | The rules, keys ignored |

MITRE also marks SV-270649 to SV-270666, SV-270672, SV-270673, and SV-270674 not applicable inside containers, except SV-270661, and SV-270665 only when openssh-server is not installed. The check text has no container exception, and this skill audits the machine it runs on as it is.

## 6. Adding a control

1. Copy its text and tags from the MITRE control file into a new entry in `config/controls.json`, in rule ID order. If its check text ends in a judgment the machine cannot make, put the entry in `config/review.json` instead, with a `reason` and without `checks`, and add it to section 4.4.
2. Write its `checks` with existing kinds that test what its `check_text` tests. Add `requires_package` only when the check text says the control is not applicable without that package.
3. Run `python3 scripts/audit_cli.py run <rule ID>` and compare the result with the manual check in `check_text`, run by hand.

A control no kind can test needs a new kind: a new class in the family file in `scripts/classes/`, an entry in `Auditor.CHECKS` in `auditor.py`, and a `$defs` entry in the schema, referenced from `checks`.
