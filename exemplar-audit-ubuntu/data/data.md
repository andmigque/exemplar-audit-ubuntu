# Data

## 1. Files

| File | Holds |
|---|---|
| `data/controls.json` | The STIG controls this skill audits, each with its MITRE STIG text and its checks |
| `schema/controls.schema.json` | The JSON Schema (Draft 2020-12) every run validates against |
| `data/review.json` | The STIG controls a person checks by hand, each with its MITRE STIG text and the reason. The script does not read it |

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
| `not_applicable_service` | Optional. A systemd unit whose running exempts the control; when `systemctl is-enabled` reports `enabled` and `is-active` reports `active`, the control is `not_applicable` and no check runs. `is-active` is asked only when the unit is enabled, so without systemd running an enabled unit makes the control an `error` |
| `checks` | One or more checks, each one of the kinds in section 3. Evidence from any check makes the control a finding |

Every field except `requires_package`, `not_applicable_service`, and `checks` is copied from the MITRE control file of the same rule ID, at tag v1.4.2.

### 2.3 review

`data/review.json` has the same `info`, and its `controls` hold the same fields as section 2.2 without `requires_package`, `not_applicable_service`, and `checks`, plus:

| Field | Value |
|---|---|
| `reason` | Why the check needs a person's judgment |

## 3. Kinds of check

Each kind is one class in `scripts/classes/`, in the file for its family: `files.py`, `packages.py`, `services.py`, `tools.py`, `settings.py`, `audit.py`, `metadata.py`, `desktop.py`, `kernel.py`, `accounts.py`, `storage.py`, `firewall.py`, `lines.py`, or `certificates.py`. Commands run without a shell, with their arguments fixed in the class; the data supplies only names and paths.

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
| `data/` and `schema/` | The absolute path of the AIDE configuration |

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

Runs `auditctl -l` once per run. A finding for each rule that no loaded rule covers. A loaded rule covers a required one when both have the same `-a` action, `-w` path, and `-F` and `-C` conditions, the loaded `-p` letters include the required ones, and the loaded `-S` syscalls include the required ones; `-S all`, or no `-S`, includes every syscall. Keys (`-k` and `-F key=`) are ignored, as the check texts allow. Loaded rules that differ only in syscalls count as one, so a rule split over several lines still covers. The unset login ID matches whether it is written `-1`, `4294967295`, or `unset`. A `-w` path matches with or without a trailing slash, as `/etc/cron.d` and `/etc/cron.d/` name the same directory. On a 32-bit machine, rules with `-F arch=b64` are skipped, as the check texts' notes allow.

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

`file_lacks`, `file_contains`, `setting`, and `file_lines` read `files`, and `certificate_subject` reads `paths`, as `grep -r` reads them. A path with `*`, `?`, or `[` is a glob and names every path it matches, sorted. A directory names every file below it; links to directories are not followed. Any other path names itself. So `/etc/ssh/sshd_config*` reads `sshd_config` and every file in `sshd_config.d`.

### 3.15 blank_password, unique_uid, and account_locked

| Field | Value |
|---|---|
| `file` | `blank_password`: the shadow file, such as `/etc/shadow`. `unique_uid`: the passwd file, such as `/etc/passwd` |
| `shells` | `unique_uid` only. The file that lists login shells, such as `/etc/shells` |
| `user` | `account_locked` only. The account name, such as `root` |

- `blank_password` is a finding for each account whose second field is empty, as `awk -F: '!$2 {print $1}'` lists them. Reading `/etc/shadow` needs root; without it the check is an error.
- `unique_uid` is a finding for each user ID that two or more interactive accounts share, as `awk -F ":" 'list[$3]++{print $1, $3}'` lists them. An account is interactive when its login shell is listed in `shells`; an empty shell field is `/bin/sh`. So `nologin`, `false`, and `sync` accounts are not interactive.
- `account_locked` runs `passwd -S <user>`. A finding when the second word of its output is not `L`. `passwd -S` needs root; when it fails, as it does without root or for an account that does not exist, the check is an error.

### 3.16 partitions_encrypted

| Field | Value |
|---|---|
| `crypttab` | The absolute path of the crypttab file, such as `/etc/crypttab` |
| `boot` | The mount points of boot partitions, such as `/boot` and `/boot/efi` |

Lists partitions with `lsblk --json --paths`, the partition table `fdisk -l` reads. A disk used whole, without a partition table, counts as one partition when it holds a file system, is mounted, or has children such as LVM volumes or an opened LUKS device; disks held in memory, `/dev/zram*` and `/dev/ram*`, do not. A finding for each partition with no entry in `crypttab`. Skipped are removable partitions, BIOS boot partitions, which hold GRUB and no file system, and partitions mounted on a `boot` mount point.

An entry lists a partition when its second field, the source device, names it by path, `UUID=`, `PARTUUID=`, or `LABEL=`, or by its `/dev/disk/by-uuid`, `by-partuuid`, or `by-label` link, in any letter case. Comment lines start with `#`. A missing `crypttab` lists nothing. A missing or failing `lsblk` is an error.

### 3.17 ufw_rate_limit

| Field | Value |
|---|---|
| `rules` | ufw's IPv4 rule file, such as `/etc/ufw/user.rules` |
| `rules6` | ufw's IPv6 rule file, such as `/etc/ufw/user6.rules` |

Runs `ss --no-header --listening --numeric --tcp` for the listening TCP ports, and reads the `### tuple ###` lines ufw saves for each rule. A finding for each port and IP version that no rule covers. Each listener is checked against the file for its IP version; one on `*` accepts both, so it needs a rule in each. Listeners on loopback addresses, `127.0.0.0/8` and `::1`, are skipped.

A rule covers a port when it is inbound, its action is `limit` or `deny`, with or without logging, its protocol is `tcp` or `any`, and its destination ports name the port, singly, in a list, or in a range. Route rules and rules for any port cover nothing. The tuples hold the ports of application profiles, such as OpenSSH, which `ufw status` shows only by name. A missing rule file holds no rules. The rule files need root; without it the check is an error, as is a missing or failing `ss`.

### 3.18 file_lines

| Field | Value |
|---|---|
| `files` | Absolute paths, globs, or directories to read (section 3.14) |
| `select` | A Python regular expression that picks the lines to judge |
| `pattern` | A Python regular expression every selected line must match |
| `required` | Optional, `true` by default. With `false`, no selected line passes |

Both expressions are searched anywhere in each line, as `grep -E` finds them, and are case sensitive unless they start with `(?i)`. Comment lines are lines like any other, so `select` skips them itself, as `^[^#]*` does.

A finding for each selected line that `pattern` does not match, as `grep select | grep -v pattern` lists them, and, when required, once when no line is selected. A missing file has no lines. An unreadable file is an error. Use it where a check text requires every line of a kind to hold a value, such as `audit=1` on each `linux` line of `grub.cfg`.

### 3.19 certificate_subject

| Field | Value |
|---|---|
| `paths` | Absolute paths, globs, or directories to read (section 3.14) |
| `subject` | A Python regular expression, searched in each certificate's subject |

Reads every PEM certificate (`-----BEGIN CERTIFICATE-----`) in every file and decodes its subject from the certificate's DER. The subject is written as RFC 4514 and `openssl x509 -subject -nameopt RFC2253` write it, most specific attribute first, such as `CN=DoD Root CA 3,OU=PKI,OU=DoD,O=U.S. Government,C=US`. The issuer is not read, so a certificate a DoD root issued does not match a DoD root's subject.

A finding when no subject matches. Files without a certificate, such as the Java keystore in `/etc/ssl/certs/java`, and links that point nowhere are skipped; an unreadable file is an error. The expression must compile, or the run stops with exit 7.

### 3.20 file_text

| Field | Value |
|---|---|
| `file` | The absolute path of the file |
| `text` | The expected text |

Splits the file and the text into words at runs of whitespace and compares the words, so line breaks, indentation, and blank lines do not count; every other character, quotation marks and punctuation included, must match. A finding when the file is missing or a word differs; the evidence names the first word that differs. An unreadable file is an error.

### 3.21 time_zone

| Field | Value |
|---|---|
| `file` | The absolute path of the link, `/etc/localtime` |
| `zones` | The allowed time zones, as tz database names such as `Etc/UTC` |

Reads where the link points, as `timedatectl` does, and takes the part after the last `zoneinfo/` as the time zone, so the check works without systemd running. A finding when the zone is not in `zones`, when the file is missing, or when it is a file and not a link, since then it names no time zone. A link that cannot be read is an error.

### 3.22 path_absent

| Field | Value |
|---|---|
| `paths` | Absolute paths or globs that must not exist |

A finding for each path, or each path a glob matches, that exists. Links are followed, as `ls -L` follows them, so a link that points nowhere does not exist.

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
| SV-270667 | UBTU-24-100820 | medium |  | `setting` `Ciphers` equals the four FIPS ciphers in /etc/ssh/sshd_config* |
| SV-270668 | UBTU-24-100830 | medium |  | `setting` `MACs` equals the four FIPS MACs in /etc/ssh/sshd_config* |
| SV-270669 | UBTU-24-100840 | medium |  | `setting` `KexAlgorithms` equals the six FIPS key exchanges in /etc/ssh/sshd_config* |
| SV-270670 | UBTU-24-100850 | medium | | `setting` `Ciphers` equals the four FIPS ciphers in /etc/ssh/ssh_config* |
| SV-270671 | UBTU-24-100860 | medium | | `setting` `MACs` equals the four FIPS MACs in /etc/ssh/ssh_config* |
| SV-270672 | UBTU-24-100900 | medium | | `package_present` opensc-pkcs11 |
| SV-270673 | UBTU-24-100910 | medium | | `package_present` libpam-pkcs11 |
| SV-270674 | UBTU-24-101000 | medium | | `package_present` vlock |
| SV-270675 | UBTU-24-102000 | high | | `file_contains` `password_pbkdf2 root grub.pbkdf2.` in /boot/grub/grub.cfg |
| SV-270676 | UBTU-24-102010 | medium | | `file_lines` `audit=1` on every `GRUB_CMDLINE_LINUX` line of /etc/default/grub and every `linux` line of /boot/grub/grub.cfg |
| SV-270677 | UBTU-24-200000 | low | | `file_lines` `maxlogins` 10 or less in /etc/security/limits.conf and /etc/security/limits.d/*.conf |
| SV-270678 | UBTU-24-200020 | medium | gnome-shell | `gsettings` screensaver `lock-enabled` true, `lock-delay` at most 0, session `idle-delay` at most 600 |
| SV-270679 | UBTU-24-200040 | medium | gnome-shell | `file_contains` the `automount-open` lock in /etc/dconf/db/*.d/locks |
| SV-270680 | UBTU-24-200060 | medium | | `file_lines` `TMOUT` set and not 0 in /etc/bash.bashrc and /etc/profile.d/* |
| SV-270681 | UBTU-24-200090 | medium | | `file_contains` `auth.*`, `authpriv.*`, and `daemon.*` in /etc/rsyslog.* |
| SV-270683 | UBTU-24-200260 | medium | | `setting` INACTIVE 1 to 35 in /etc/default/useradd |
| SV-270684 | UBTU-24-200280 | medium | | `audit_rule` `-w /etc/passwd -p wa` |
| SV-270685 | UBTU-24-200290 | medium | | `audit_rule` `-w /etc/group -p wa` |
| SV-270686 | UBTU-24-200300 | medium | | `audit_rule` `-w /etc/shadow -p wa` |
| SV-270687 | UBTU-24-200310 | medium | | `audit_rule` `-w /etc/gshadow -p wa` |
| SV-270688 | UBTU-24-200320 | medium | | `audit_rule` `-w /etc/security/opasswd -p wa` |
| SV-270689 | UBTU-24-200580 | medium | | `audit_rule` execve with `uid!=euid` and `euid=0`, and with `gid!=egid` and `egid=0`, b32 and b64 |
| SV-270690 | UBTU-24-200610 | low | | `file_contains` `pam_faillock.so` in /etc/pam.d/common-auth; `file_contains` `silent` and `audit`, `setting` deny at most 3, fail_interval at most 900, unlock_time 0 in /etc/security/faillock.conf |
| SV-270691 | UBTU-24-200640 | medium |  | `setting` `Banner` /etc/issue.net in /etc/ssh/sshd_config*; `file_text` the DOD banner in /etc/issue.net |
| SV-270692 | UBTU-24-200650 | medium | gdm3 | `setting` banner-message-enable true in /etc/gdm3/greeter.dconf-defaults |
| SV-270693 | UBTU-24-200660 | medium | gdm3 | `file_contains` the DOD banner as banner-message-text in /etc/gdm3/greeter.dconf-defaults |
| SV-270694 | UBTU-24-200680 | medium |  | `file_text` the acknowledgement script in /etc/profile.d/ssh_confirm.sh |
| SV-270695 | UBTU-24-300001 | low | | `file_lines` no `AllowUnauthenticated` set to anything but false in /etc/apt/apt.conf.d |
| SV-270696 | UBTU-24-300006 | medium | | `file_mode` at most 7755 for `*.so*` files below /lib, /lib64, /usr/lib, /usr/lib64 |
| SV-270697 | UBTU-24-300007 | medium | | `file_owner` root for `*.so*` files below /lib, /lib64, /usr/lib, /usr/lib64 |
| SV-270698 | UBTU-24-300008 | medium | | `file_owner` root for directories below /lib, /lib64, /usr/lib, /usr/lib64 |
| SV-270699 | UBTU-24-300009 | medium | | `file_group` root for `*.so*` files below /lib, /lib64, /usr/lib, /usr/lib64 |
| SV-270700 | UBTU-24-300010 | medium | | `file_group` root for directories below /lib, /usr/lib, /lib64 |
| SV-270701 | UBTU-24-300011 | medium | | `file_mode` at most 7755 for files below /bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin |
| SV-270702 | UBTU-24-300012 | medium | | `file_owner` root for files below /bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin |
| SV-270703 | UBTU-24-300013 | medium | | `file_group` root, daemon, adm, shadow, mail, crontab, or _ssh for owner-executable files below /bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin |
| SV-270704 | UBTU-24-300014 | medium | | `setting` dictcheck 1 in /etc/security/pwquality.conf |
| SV-270705 | UBTU-24-300016 | medium | | `setting` `enforcing` 1 in /etc/security/pwquality.conf; `file_contains` a `password requisite pam_pwquality.so` line in /etc/pam.d/common-password whose `retry` is not 0 or above 3 |
| SV-270706 | UBTU-24-300017 | low | | `file_contains` an `auth` line for `pam_faildelay.so` with `delay` 4000000 or more in /etc/pam.d/common-auth |
| SV-270707 | UBTU-24-300021 | medium | | `file_lacks` `!authenticate` in /etc/sudoers and /etc/sudoers.d |
| SV-270708 | UBTU-24-300022 | high |  | `setting` `X11Forwarding` no in /etc/ssh/sshd_config* |
| SV-270709 | UBTU-24-300023 | medium |  | `setting` `X11UseLocalhost` yes in /etc/ssh/sshd_config* |
| SV-270711 | UBTU-24-300025 | high | gnome-shell | `gsettings` media-keys `logout` equals `['']` |
| SV-270712 | UBTU-24-300026 | high | | `service_masked` ctrl-alt-del.target |
| SV-270713 | UBTU-24-300027 | high | | `blank_password` /etc/shadow |
| SV-270714 | UBTU-24-300028 | high | | `file_lacks` `nullok` in /etc/pam.d/common-password and /etc/pam.d/common-auth |
| SV-270715 | UBTU-24-300029 | medium | | `audit_rule` `-w /var/log/journal -p wa` |
| SV-270716 | UBTU-24-300030 | medium | | `setting` UMASK 077 in /etc/login.defs |
| SV-270717 | UBTU-24-300031 | high |  | `setting` `PermitEmptyPasswords` no and `PermitUserEnvironment` no in /etc/ssh/sshd_config |
| SV-270718 | UBTU-24-300039 | medium | | `file_contains` `install usb-storage /bin/false` and `blacklist usb-storage` in /etc/modprobe.d/* |
| SV-270720 | UBTU-24-400000 | medium | | `unique_uid` /etc/passwd, with login shells from /etc/shells |
| SV-270721 | UBTU-24-400020 | medium | | `file_contains` an `auth` line for `pam_pkcs11.so` in /etc/pam.d/common-auth |
| SV-270722 | UBTU-24-400030 | medium |  | `setting` `PubkeyAuthentication` yes in /etc/ssh/sshd_config* |
| SV-270723 | UBTU-24-400060 | medium | | `file_contains` an uncommented `cert_policy` with `ocsp_on` in the `pkcs11_module opensc` block of /etc/pam_pkcs11/pam_pkcs11.conf |
| SV-270724 | UBTU-24-400110 | medium | | `account_locked` root |
| SV-270725 | UBTU-24-400220 | medium | | `file_contains` a `password` line for `pam_unix.so` with `sha512` and `rounds` 100000 or more in /etc/pam.d/common-password |
| SV-270726 | UBTU-24-400260 | medium | | `setting` `ucredit` at most -1 in /etc/security/pwquality.conf |
| SV-270727 | UBTU-24-400270 | medium | | `setting` `lcredit` at most -1 in /etc/security/pwquality.conf |
| SV-270728 | UBTU-24-400280 | medium | | `setting` `dcredit` at most -1 in /etc/security/pwquality.conf |
| SV-270729 | UBTU-24-400290 | medium | | `setting` `difok` at least 8 in /etc/security/pwquality.conf |
| SV-270730 | UBTU-24-400300 | medium | | `setting` `PASS_MIN_DAYS` at least 1 in /etc/login.defs |
| SV-270731 | UBTU-24-400310 | medium | | `setting` `PASS_MAX_DAYS` 1 to 60 in /etc/login.defs |
| SV-270732 | UBTU-24-400320 | medium | | `setting` `minlen` at least 15 in /etc/security/pwquality.conf |
| SV-270733 | UBTU-24-400330 | medium | | `setting` `ocredit` at most -1 in /etc/security/pwquality.conf |
| SV-270734 | UBTU-24-400340 | low | libpam-pkcs11 | `setting` offline_credentials_expiration 1 in /etc/sssd/sssd.conf and /etc/sssd/conf.d/*.conf |
| SV-270735 | UBTU-24-400360 | medium | | `file_contains` `services` with `pam`, `pam_cert_auth = True`, and `certificate_verification` with `ca_cert` in /etc/sssd/sssd.conf |
| SV-270736 | UBTU-24-400370 | high | | `file_contains` `ldap_user_certificate=userCertificate;binary` in /etc/sssd/sssd.conf |
| SV-270737 | UBTU-24-400375 | medium | | `file_contains` an uncommented `cert_policy` with `ca` in the `pkcs11_module opensc` block of /etc/pam_pkcs11/pam_pkcs11.conf |
| SV-270738 | UBTU-24-400380 | medium | libpam-pkcs11 | `file_contains` an uncommented `cert_policy` with `crl_auto` or `crl_offline` in /etc/pam_pkcs11/pam_pkcs11.conf |
| SV-270739 | UBTU-24-400400 | medium | | `setting` ENCRYPT_METHOD SHA512 in /etc/login.defs |
| SV-270740 | UBTU-24-500010 | medium | | `audit_rule` `-w /var/log/sudo.log -p wa` |
| SV-270741 | UBTU-24-500050 | medium |  | `setting` `UsePAM` yes in /etc/ssh/sshd_config* |
| SV-270742 | UBTU-24-600000 | medium |  | `setting` `ClientAliveCountMax` 1 in /etc/ssh/sshd_config* |
| SV-270743 | UBTU-24-600010 | medium |  | `setting` `ClientAliveInterval` 1 to 600 in /etc/ssh/sshd_config* |
| SV-270744 | UBTU-24-600030 | high | | `kernel_parameter` crypto.fips_enabled 1 |
| SV-270745 | UBTU-24-600060 | medium | | `certificate_subject` `CN=DoD Root CA` in /etc/ssl/certs |
| SV-270747 | UBTU-24-600090 | medium | | `partitions_encrypted` /etc/crypttab, skipping /boot and /boot/efi |
| SV-270749 | UBTU-24-600140 | low |  | `kernel_parameter` kernel.dmesg_restrict 1; `setting` every saved value 1 in the sysctl folders and /etc/sysctl.conf |
| SV-270750 | UBTU-24-600150 | medium | | `sticky_bit` for directories below / |
| SV-270751 | UBTU-24-600160 | low | | `file_contains` a `server` line, and `file_lines` `maxpoll` 16 or less on every `server` and `pool` line, in /etc/chrony* |
| SV-270752 | UBTU-24-600180 | low | | `setting` makestep `1 -1` in /etc/chrony/chrony.conf |
| SV-270753 | UBTU-24-600190 | medium |  | `kernel_parameter` net.ipv4.tcp_syncookies 1; `setting` saved as 1 in the sysctl `*.conf` files and /etc/sysctl.conf |
| SV-270754 | UBTU-24-600200 | medium | | `ufw_active`; `ufw_rate_limit` /etc/ufw/user.rules and /etc/ufw/user6.rules |
| SV-270755 | UBTU-24-600230 | medium | | `path_absent` /sys/class/net/*/wireless |
| SV-270756 | UBTU-24-700010 | medium | | `file_mode` files under /var/log at most 7640, except `*[bw]tmp`, `*lastlog`, `history.log`, and `eipp.log.xz` |
| SV-270757 | UBTU-24-700020 | medium | | `file_mode` directories under /run/log/journal and /var/log/journal at most 2640, files at most 0640 |
| SV-270758 | UBTU-24-700030 | medium | | `file_mode` /usr/bin/journalctl at most 0740 |
| SV-270759 | UBTU-24-700040 | medium | | `file_owner` /usr/bin/journalctl root |
| SV-270760 | UBTU-24-700050 | medium | | `file_group` /usr/bin/journalctl root |
| SV-270761 | UBTU-24-700060 | medium | | `file_group` directories under /run/log/journal and /var/log/journal systemd-journal |
| SV-270762 | UBTU-24-700070 | medium | | `file_group` files under /run/log/journal and /var/log/journal systemd-journal |
| SV-270763 | UBTU-24-700080 | medium | | `file_owner` directories under /run/log/journal and /var/log/journal root |
| SV-270764 | UBTU-24-700090 | medium | | `file_owner` files under /run/log/journal and /var/log/journal root |
| SV-270765 | UBTU-24-700100 | medium | | `file_group` /var/log syslog |
| SV-270766 | UBTU-24-700110 | medium | | `file_owner` /var/log root |
| SV-270767 | UBTU-24-700120 | medium | not while rsyslog is enabled and active | `file_mode` /var/log 0755 |
| SV-270768 | UBTU-24-700130 | medium | | `file_group` /var/log/syslog adm |
| SV-270769 | UBTU-24-700140 | medium | | `file_owner` /var/log/syslog syslog |
| SV-270770 | UBTU-24-700150 | medium | | `file_mode` /var/log/syslog 0640 |
| SV-270771 | UBTU-24-700300 | medium | | `file_contains` the `nx` flag in /proc/cpuinfo |
| SV-270772 | UBTU-24-700310 | medium |  | `kernel_parameter` kernel.randomize_va_space 2; `setting` no saved value but 2 in /etc/sysctl.conf and /etc/sysctl.d |
| SV-270773 | UBTU-24-700320 | medium |  | `setting` `Unattended-Upgrade::Remove-Unused-Dependencies` and `Unattended-Upgrade::Remove-Unused-Kernel-Packages` `"true";` in /etc/apt/apt.conf.d/50unattended-upgrades |
| SV-270775 | UBTU-24-900040 | medium | | `file_mode` 0640 on /etc/audit/audit.rules, /etc/audit/rules.d/*, and /etc/audit/auditd.conf |
| SV-270776 | UBTU-24-900050 | medium | | `file_owner` root on /etc/audit/audit.rules, /etc/audit/rules.d/*, and /etc/audit/auditd.conf |
| SV-270777 | UBTU-24-900060 | medium | | `file_group` root on /etc/audit/audit.rules, /etc/audit/rules.d/*, and /etc/audit/auditd.conf |
| SV-270778 | UBTU-24-900070 | medium | | `audit_rule` `path=/bin/su` execution, the path as the check text writes it |
| SV-270779 | UBTU-24-900080 | medium | | `audit_rule` /usr/bin/chfn execution |
| SV-270780 | UBTU-24-900090 | medium | | `audit_rule` /usr/bin/mount execution |
| SV-270781 | UBTU-24-900100 | medium | | `audit_rule` /usr/bin/umount execution |
| SV-270782 | UBTU-24-900110 | medium | | `audit_rule` /usr/bin/ssh-agent execution |
| SV-270783 | UBTU-24-900120 | medium | | `audit_rule` /usr/lib/openssh/ssh-keysign execution |
| SV-270784 | UBTU-24-900130 | medium | | `audit_rule` setxattr, fsetxattr, lsetxattr, removexattr, fremovexattr, and lremovexattr, for `auid>=1000` and for `auid=0`, b32 and b64 |
| SV-270785 | UBTU-24-900140 | medium | | `audit_rule` chown, fchown, fchownat, and lchown, b32 and b64 |
| SV-270786 | UBTU-24-900150 | medium | | `audit_rule` chmod, fchmod, and fchmodat, b32 and b64 |
| SV-270787 | UBTU-24-900160 | medium | | `audit_rule` creat, open, openat, open_by_handle_at, truncate, and ftruncate failing with `-EPERM` and with `-EACCES`, b32 and b64 |
| SV-270788 | UBTU-24-900170 | medium | | `audit_rule` /usr/bin/sudo execution |
| SV-270789 | UBTU-24-900180 | medium | | `audit_rule` /usr/bin/sudoedit execution |
| SV-270790 | UBTU-24-900190 | medium | | `audit_rule` /usr/bin/chsh execution |
| SV-270791 | UBTU-24-900200 | medium | | `audit_rule` /usr/bin/newgrp execution |
| SV-270792 | UBTU-24-900210 | medium | | `audit_rule` /usr/bin/chcon execution |
| SV-270793 | UBTU-24-900220 | medium | | `audit_rule` /sbin/apparmor_parser execution |
| SV-270794 | UBTU-24-900230 | medium | | `audit_rule` /usr/bin/setfacl execution |
| SV-270795 | UBTU-24-900240 | medium | | `audit_rule` /usr/bin/chacl execution |
| SV-270796 | UBTU-24-900250 | medium | | `audit_rule` `-w /var/log/faillog -p wa` |
| SV-270797 | UBTU-24-900260 | medium | | `audit_rule` `-w /var/log/lastlog -p wa` |
| SV-270798 | UBTU-24-900270 | medium | | `audit_rule` /usr/bin/passwd execution |
| SV-270799 | UBTU-24-900280 | medium | | `audit_rule` /sbin/unix_update execution |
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
| SV-270810 | UBTU-24-900590 | medium | | `audit_rule` `-w /var/log/wtmp -p wa` |
| SV-270811 | UBTU-24-900600 | medium | | `audit_rule` `-w /var/run/utmp -p wa` |
| SV-270812 | UBTU-24-900610 | medium | | `audit_rule` `-w /var/log/btmp -p wa` |
| SV-270813 | UBTU-24-900730 | medium | | `audit_rule` `-w /sbin/modprobe -p x` |
| SV-270814 | UBTU-24-900740 | medium | | `audit_rule` `-w /bin/kmod -p x` |
| SV-270815 | UBTU-24-900750 | medium | | `audit_rule` `-w /usr/sbin/fdisk -p x` |
| SV-270820 | UBTU-24-901220 | low |  | `time_zone` UTC or GMT from /etc/localtime |
| SV-270821 | UBTU-24-901230 | medium | | `file_mode` 0755 on /sbin/auditctl, aureport, ausearch, autrace, auditd, audispd*, and augenrules |
| SV-270822 | UBTU-24-901240 | medium | | `file_owner` root on the audit tools in /sbin |
| SV-270823 | UBTU-24-901250 | medium | | `file_group` root on the audit tools in /sbin |
| SV-270824 | UBTU-24-901260 | medium | | `file_mode` `7755` on directories under /bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, and /usr/local/sbin |
| SV-270825 | UBTU-24-901270 | medium | | `file_owner` root on directories under /bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, and /usr/local/sbin |
| SV-270826 | UBTU-24-901280 | medium | | `file_group` root on directories under /bin, /sbin, /usr/bin, /usr/sbin, /usr/local/bin, and /usr/local/sbin |
| SV-270827 | UBTU-24-901300 | medium | | `setting` `log_file` /var/log/audit/audit.log when set; `file_mode` `0600` on /var/log/audit/* |
| SV-270828 | UBTU-24-901310 | medium | | `setting` `log_file` /var/log/audit/audit.log when set; `file_owner` root on /var/log/audit/* |
| SV-270829 | UBTU-24-901350 | medium | | `setting` `log_group` root in /etc/audit/auditd.conf; `setting` `log_file` /var/log/audit/audit.log when set; `file_group` root on /var/log/audit/* |
| SV-270830 | UBTU-24-901380 | medium | | `setting` `log_file` /var/log/audit/audit.log when set; `file_mode` `0750` on /var/log/audit |
| SV-270831 | UBTU-24-909890 | medium |  | `file_contains` a `p+i+n+u+g+s+b+acl+xattrs+sha512` line for each of the six audit tools in /etc/aide/aide.conf |
| SV-270832 | UBTU-24-909000 | medium |  | `file_contains` `-e 2` in /etc/audit/audit.rules |
| SV-274869 | UBTU-24-300019 | medium | | `file_lines` no `ALL ALL=(ALL) ALL` or `ALL ALL=(ALL:ALL) ALL` line in /etc/sudoers and /etc/sudoers.d |
| SV-274870 | UBTU-24-200270 | medium | | `audit_rule` `-w /etc/cron.d -p wa` and `-w /var/spool/cron -p wa` |
| SV-274871 | UBTU-24-200043 | medium | gnome-shell | `gsettings` screensaver `picture-uri` not writable |
| SV-274872 | UBTU-24-200041 | medium | gnome-shell | `gsettings` media-handling `autorun-never` not writable |
| SV-274873 | UBTU-24-200042 | medium | gnome-shell | `gsettings` smartcard `removal-action` not writable |
| SV-279938 | UBTU-24-100050 | high |  | `package_absent` nfs-common, nfs-kernel-server |

### 4.1 Applicability

SV-270650 and SV-270651 require aide, because their check text makes them not applicable without AIDE. SV-270652's check text has no such exception, so without AIDE `/etc/default/aide` is missing and the control is a finding.

### 4.2 The AIDE baseline hash

SV-270651's `sha256` is the hash in its check text. The `aide.conf` shipped in the Ubuntu 24.04 aide-common package, version 0.18.6-2ubuntu0.1, has the same SHA-256.

### 4.3 The AIDE schedule

SV-270651 passes its schedule check when a line with `aide`, in any letter case, is in `/etc/cron.daily/dailyaidecheck`, `/etc/systemd/system/dailyaidecheck.timer`, or `/usr/lib/systemd/system/dailyaidecheck.timer`. These are the cron script and timer unit aide-common installs. The check text also accepts any cron file that mentions aide, and lists running timers with systemctl. This check reads the files, so it works without systemd running.

### 4.4 Controls a person checks

These controls are in `data/review.json` and stay out of `data/controls.json`. Their check text ends in a judgment the machine cannot make.

| Rule ID | STIG ID | Severity | Reason |
|---|---|---|---|
| SV-270682 | UBTU-24-200250 | medium | Nothing on the machine marks an account as temporary |
| SV-270719 | UBTU-24-300041 | medium | The firewall's allowed ports, protocols, and services are compared with the site's PPSM CLSA and the PPSM CAL |
| SV-270746 | UBTU-24-600070 | medium | An active kdump-tools service is a finding only when its use is not documented with the ISSO |
| SV-270748 | UBTU-24-600130 | high | Which sudo group members need access to security functions is the site's decision |
| SV-270816 | UBTU-24-900920 | low | Whether the audit partition holds a week of records depends on how busy the system is, which its check text leaves to a person |
| SV-270817 | UBTU-24-900950 | low | Whether the weekly cron script offloads audit logs to external media, and whether the system is standalone, need a person |
| SV-270818 | UBTU-24-900960 | low | space_left must be at least 25 percent of the audit storage, and action_mail_acct must be the address of the site's SA and ISSO |
| SV-270819 | UBTU-24-900980 | low | action_mail_acct must name an account of the site's security personnel |
| SV-274868 | UBTU-24-300020 | medium | A `NOPASSWD` entry is a finding only when it is not documented with the ISSO as an administrative group using MFA |
| SV-278917 | UBTU-24-700400 | high | Vendor support depends on Canonical's support schedule |

### 4.5 The graphical logon

SV-270692 and SV-270693 require gdm3. Their check text makes them not applicable without a graphical user interface, and the file they read, `/etc/gdm3/greeter.dconf-defaults`, ships with gdm3.

### 4.6 The DOD banner

SV-270693's pattern is the banner in its check text. Where the check text writes `\s+` between paragraphs, the pattern accepts spaces or the two characters `\n`, as the fix text writes them; the rest must match exactly. The value may be in single or double quotes, and the line must start with `banner-message-text=`, as the check text's `grep ^banner-message-text` requires.

### 4.7 The password lifetime

SV-270731's check text calls a `PASS_MAX_DAYS` value "less than 60" a finding, while its title and fix require a 60-day maximum. This skill follows the title and fix: a value from 1 to 60 passes. `-1`, which turns the limit off, and `0` are findings.

### 4.8 SSSD sections

SV-270735's check text reads the line after `[sssd]` and `[pam]` with `grep -A 1`. This skill finds each line anywhere in `/etc/sssd/sssd.conf`: a `services` line that lists `pam`, `pam_cert_auth = True` in any letter case, and a `certificate_verification` line that lists `ca_cert`. SSSD sets `services` only in `[sssd]` and `pam_cert_auth` only in `[pam]`. SV-270735 and SV-270736 read only `sssd.conf`, as their check texts do, not `/etc/sssd/conf.d`. The file is readable only by root.

### 4.9 PAM lines

SV-270705, SV-270706, SV-270723, and SV-270725 use `file_contains` patterns that match only uncommented lines, so a line the check text finds commented out never passes. A PAM control field written in brackets, such as `[success=1 default=ignore]`, counts as one field.

- SV-270705 passes a `retry` that is 1, 2, or 3, or not set: the check text makes only 0, above 3, or no line a finding.
- SV-270706 and SV-270725 compare `delay` and `rounds` as whole numbers, so `delay=40000000` passes and `delay=400000` does not.
- SV-270725 needs `rounds` set. Without it, `pam_unix.so` hashes with 5000 rounds, less than the check text's 100000.

### 4.10 Smart card controls

SV-270738 requires libpam-pkcs11. Its check text makes it not applicable when smart card authentication is not used, and pam_pkcs11, the module whose file it reads, is how this system uses one. SV-270737 has no such note, so without `/etc/pam_pkcs11/pam_pkcs11.conf` it is a finding. SV-270737 reads only the `pkcs11_module opensc` block, as its check text's `awk` does; SV-270738's check text greps `cert_policy` anywhere in the file.

### 4.11 Password hashes

SV-270739 passes only `ENCRYPT_METHOD SHA512`. Of the methods `login.defs` takes, DES, MD5, SHA256, SHA512, BCRYPT, and YESCRYPT, SHA512 is the strongest that FIPS 140-3 approves, so "SHA512 or greater" admits no other.

### 4.12 Disk encryption

SV-270747 compares the partitions with `/etc/crypttab`, as its check text does with `fdisk -l` and `more /etc/crypttab` (section 3.16). Swap partitions are persistent, so they need an entry too. The check text makes the control not applicable when a documented mission requirement exempts the data at rest; a person applies that exemption to the finding.

### 4.13 Rate limits

SV-270754 checks that ufw is active, and that every listening TCP port has a `LIMIT` or `DENY` rule (section 3.17). The check text names the `LISTEN` state, which only TCP sockets have. It skips loopback listeners, such as systemd-resolved on `127.0.0.53`: the requirement covers network interfaces, and no other machine can connect to them. It reads ufw's rule files rather than `ufw status`, because `ufw status` names an application profile without its ports.

### 4.14 The NX bit

SV-270771 reads the `flags` line of `/proc/cpuinfo` for `nx`, as `grep -w nx` finds it, and does not run `dmesg`. The check text passes the control when `dmesg` shows NX protection active, and otherwise makes it a finding only when `flags` lacks `nx`. The kernel shows NX protection active only when the processor has it, so `flags` decides the result either way. `dmesg` also needs root and loses its boot messages when the ring buffer wraps.

### 4.15 The automount lock

SV-270679's check text reads the locks of the dconf database that `/etc/dconf/profile/user` names, `local` in its example. This skill reads the locks of every database in `/etc/dconf/db/*.d/locks`, so a lock in any system database passes. It requires gnome-shell, the GNOME desktop, because the check text makes the control not applicable without a graphical user interface.

### 4.16 Lines that must all hold a value

SV-270676 needs `audit=1` on every `GRUB_CMDLINE_LINUX` and `GRUB_CMDLINE_LINUX_DEFAULT` line and every `linux` line of `grub.cfg`; a missing file or a file with no such line is a finding. SV-270677 needs every uncommented `maxlogins` line in the limits files to be 10 or less, and at least one. SV-270680 needs at least one uncommented `TMOUT=` line, and none set to 0. SV-270695 passes with no `AllowUnauthenticated` line; a line that is not commented with `#` or `//` must set it to one of APT's false values: `false`, `no`, `off`, `without`, `disable`, or `0`.

### 4.17 USB storage and smart cards

SV-270718 reads `/etc/modprobe.d/*`, as its check text's `grep` does, and needs both an `install usb-storage /bin/false` line and a `blacklist usb-storage` line, uncommented; `blacklist` matches in any letter case, as `grep -i` finds it. SV-270734 requires libpam-pkcs11, as SV-270738 does: its check text makes it not applicable without smart card authentication, and pam_pkcs11 is the smart card module SV-270721 requires.

### 4.18 DoD root certificates

SV-270745's check text asks for a certificate in `/etc/ssl/certs` whose subject matches "DOD ROOT CA". Its example command, `grep -ir DOD`, searches the PEM text, where a certificate's names are base64 and a short word such as `DOD` can appear by chance. So the check decodes each certificate's subject and needs a `CN` that starts with `DoD Root CA`, in any letter case (section 3.19).

### 4.19 Time servers

SV-270751 reads `/etc/chrony*`, as its check text's `grep -ir` does, so `chrony.conf` and the files in `/etc/chrony` count. It needs a `server` line, and every `server` and `pool` line must set `maxpoll` 16 or less. Whether the server is an authoritative DoD time source is the site's to say; a person checks the name the evidence shows. The check text makes the control not applicable on a system that is not networked; a person applies that exemption.

### 4.20 Sudo for everyone

SV-274869 is a finding for each uncommented line that grants `ALL ALL=(ALL) ALL` or `ALL ALL=(ALL:ALL) ALL`, in any letter case and spacing. Its `file_lines` pattern, `(?!)`, matches nothing, so every selected line is reported, and `required` is false, so no such line passes.

### 4.21 The audit log location

SV-270827 to SV-270830 read the audit logs where the check text's example puts them, `/var/log/audit`: the file metadata kinds take fixed paths. So each also has a `setting` check that `log_file` in `/etc/audit/auditd.conf`, when set, is `/var/log/audit/audit.log`. A site that keeps its logs elsewhere gets a finding that quotes its `log_file` line, rather than a pass on a directory it does not use; a person then runs the check on that directory by hand.

Without auditd, `/var/log/audit/*` matches nothing, so SV-270827 and SV-270828 pass and the file part of SV-270829 passes. SV-270830 reports `/var/log/audit` missing, and SV-270829 reports `log_group` not set.

### 4.22 Directories group-owned by another group

SV-270826's check text exempts directories that are "Set Group ID up on execution (SGID) files and owned by a privileged account". The check reports every directory whose group is not root, as the check text's `find` lists them; a person decides whether a listed directory meets that exception.

### 4.23 Log and journal modes

SV-270756's `find -perm /137` reports a file with any bit outside 7640, so `max` is `7640`: the setuid, setgid, and sticky bits pass, as they do for `find`. Its note also excludes the history and `eipp.log.xz` files; this skill excludes `history.log` and `eipp.log.xz` by name, as MITRE's code does. SV-270757's directories may have up to 2640 and its files up to 0640, as its check text says, so the 2755 journal directories systemd creates are findings. SV-270758's check text says journalctl must be 740; this skill reads that as at most 0740, as MITRE's code does, so 0700 passes. A journal folder that does not exist is skipped, as `find` skips it.

### 4.24 GNOME and kernel settings

SV-270678, SV-270711, SV-274871, SV-274872, and SV-274873 require gnome-shell. Their check texts make them not applicable without a graphical user interface, and SV-270711's title applies it only when one is installed. SV-270678 follows its check text literally: an `idle-delay` of 0, which never locks, is not greater than 600 and passes. SV-274872's check text lets the ISSO document a writable `autorun-never` as an operational requirement. This skill reports the writable key as a finding, and the person who reads the audit decides whether it is documented.

SV-270749 and SV-270772 do not require a saved value; a saved value that is not 1, or not 2, is a finding. SV-270753 requires `net.ipv4.tcp_syncookies` to be saved as 1, because its check text calls a missing or commented-out line a finding. Each reads the files its check text lists. On Ubuntu 24.04, `/lib` links to `/usr/lib`, so SV-270749 and SV-270753 read the same `sysctl.d` files twice and report a wrong value in them twice.

### 4.25 Audit watch paths

SV-270810 to SV-270815 and SV-274870 require the watch path in the check text's example, such as `/sbin/modprobe`. The check text's `grep` would also accept a rule that only contains the path, such as `-w /usr/sbin/modprobe`, or any rule that mentions `kmod` or `fdisk`; this skill requires the example's path and permissions. SV-274870's fix text writes `/etc/cron.d/` and `/var/spool/cron/` with a trailing slash, which `audit_rule` matches (section 3.9).

### 4.26 /var/log and rsyslog

SV-270767's check text makes it not applicable while rsyslog is enabled and active, so it names rsyslog in `not_applicable_service` (section 2.2). On a stock Ubuntu install rsyslog runs and `/var/log` is `0775`, so the control is not applicable there.

### 4.27 Missing files

SV-270768 to SV-270770, SV-270775 to SV-270777, and SV-270821 name their files, and a missing one is a finding: the check texts expect each to exist, and none has a not-applicable note. So without rsyslog, `/var/log/syslog` is missing, and without auditd, the audit files and tools are. `/etc/audit/rules.d/*` and `/sbin/audispd*` are globs, and a glob that matches nothing selects nothing; Ubuntu 24.04's auditd ships no `audispd` program.

### 4.28 SSH server settings

SV-270667 to SV-270669, SV-270708, SV-270709, SV-270722, and SV-270741 to SV-270743 read `/etc/ssh/sshd_config*`, as their check texts' `grep -r` does: `sshd_config` and every file below `sshd_config.d`. A commented-out keyword counts as not set. Without openssh-server, `sshd_config` is missing and each control is a finding; the check texts have no exception for that.

SV-270717's check text reads only `/etc/ssh/sshd_config`, and calls either keyword commented out a finding, so both must be set to `no` there, as MITRE's code requires. SV-270743 allows 1 to 600: `ClientAliveInterval 0` turns the timeout off, which its title forbids. SV-270708's check text accepts `X11Forwarding yes` when it is documented with the ISSO as an operational requirement; a person applies that exception to the finding.

### 4.29 The SSH banners

SV-270691 requires `Banner /etc/issue.net`, the file its check text shows, and compares `/etc/issue.net` with the banner in its check text, without the quotation marks around it, word by word (section 3.20). A banner kept in another file is a finding a person can clear by reading that file. SV-270694 compares `/etc/profile.d/ssh_confirm.sh` with the script in its check text the same way, so the check text's indentation and blank lines do not count.

### 4.30 APT, AIDE, and the audit rules

SV-270773's values are `"true";`, quotation marks and semicolon included, as APT writes them; a space before the semicolon is allowed, as MITRE's code allows it. Lines that start with `//` are APT comments, and do not set the key.

SV-270831's check text asks for selection lines for "seven audit tools" and lists six, the same six as MITRE's `audit_tools` input; this skill checks those six. SV-270832 requires a `-e 2` line, as the check text's `grep` finds it; `augenrules` writes that line last. SV-279938's title names nfs-kernel-server and its check text nfs-common as well; this skill follows the check text.

### 4.31 The time zone

SV-270820's check text reads the time zone from `timedatectl status`. timedatectl takes it from the `/etc/localtime` link, and needs systemd running to answer; this skill reads the link (section 3.21). The zones that are UTC or GMT under any of their tz database names pass: `Etc/UTC`, `UTC`, `Etc/UCT`, `UCT`, `Etc/Universal`, `Universal`, `Etc/Zulu`, `Zulu`, `Etc/GMT`, `GMT`, `Etc/GMT0`, `GMT0`, `Etc/GMT+0`, `GMT+0`, `Etc/GMT-0`, `GMT-0`, `Etc/Greenwich`, and `Greenwich`. A zone that only follows GMT part of the year, such as `Europe/London`, is a finding.

### 4.32 Libraries and commands

SV-270696 and SV-270701 report what their check texts' `find -perm /022` reports, a group- or world-writable file, so `max` is `7755` (section 3.10); their titles say 0755. SV-270699's title allows a system account, and its check text's `find ! -group root` allows only root; this skill follows the check text. SV-270700 reads `/lib`, `/usr/lib`, and `/lib64`, as its check text does. On Ubuntu 24.04 `/lib` and `/lib64` are links into `/usr`, and a walk does not follow them, as `find` without `-L` does not.

SV-270702 reports every command not owned by root, as its check text's `find` lists them; a person decides whether a listed command is owned by a required system account. SV-270703 allows the seven groups its check text's `awk` filters out; a site with other required system accounts adds them to `groups`.

### 4.33 Public directories and wireless adapters

SV-270750 walks every directory below `/`, as the check text's `find /` does, mounted file systems included; `/proc` and `/sys` are skipped. SV-270755 is a finding for each interface with a `wireless` directory, as the check text's `ls -L -d` lists them (section 3.22); a person applies the check text's exception for an interface documented and approved by the ISSO. Without a wireless adapter the check text makes the control not applicable, and this skill reports a pass, since it finds no interface.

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
| SV-270667 | `Ciphers` in `sshd_config*` is exactly the four ciphers | The same ciphers in any order; not applicable with the `disable_fips` input, and skipped in containers | The check text's list, in its order |
| SV-270668, SV-270669 | `MACs` and `KexAlgorithms` in `sshd_config*` | The running server's values from `sshd -T`; not applicable in containers without SSH | The values in the files |
| SV-270670 | `Ciphers` in `/etc/ssh/ssh_config*`, the SSH client | `Ciphers` in `sshd_config`, the SSH server; not applicable when the `disable_fips` input is set, and skipped in containers | The client files |
| SV-270671 | `MACs` in `/etc/ssh/ssh_config*`, the SSH client | `sshd -T` and `MACs` in `sshd_config`, the SSH server; not applicable in containers without sshd | The client files |
| SV-270672 | `opensc-pkcs11` installed | `opensc` installed, and not applicable unless the `smart_card_enabled` input is set | `opensc-pkcs11` installed |
| SV-270676 | `audit=1` on every GRUB command line and `linux` line | Not applicable in containers | Every line (section 4.16) |
| SV-270677 | `maxlogins` 10 or less | Not applicable in containers; requires a `* hard maxlogins 10` line | Every line 10 or less, any domain and type |
| SV-270678 | `lock-enabled` true, `lock-delay` 0, `idle-delay` at most 600 | Only `idle-delay` at most the `system_inactivity_timeout` input; not applicable in containers | All three |
| SV-270679 | The lock in the profile's database | Not applicable in containers; requires gnome-shell or `/usr/bin/gnome-shell` | The lock in any database (section 4.15) |
| SV-270680 | `TMOUT` set and not 0 | Not applicable in containers; also at most the `system_activity_timeout` input, 600 | Set and not 0 |
| SV-270681 | `auth.*`, `authpriv.*`, and `daemon.*` logged | Not applicable in containers without openssh-server | All three |
| SV-270683 | `INACTIVE` above 0 and at most 35 | `INACTIVE` from 0 to 35 | 1 to 35 |
| SV-270684 to SV-270689, SV-270715, SV-270740, SV-270778, SV-270779 | The rules in the check text; the `-k` key is arbitrary | Not applicable in containers; each rule's key must match the profile's `audit_rule_keynames` input | The rules, keys ignored |
| SV-270690 | `pam_faillock.so` in `common-auth`, and five options in `faillock.conf` | The five options only | `common-auth` and the five options |
| SV-270691 | `Banner` set, and its file matches the banner exactly | Whatever file `Banner` names, compared with all whitespace removed; not applicable in containers without openssh-server | `Banner /etc/issue.net`, compared word by word (section 4.29) |
| SV-270692 | Uncommented `banner-message-enable=true`; not applicable without a GUI | Any line with `banner-message-enable = true`, commented lines included; skipped when `which Xorg` fails | Uncommented line; requires gdm3 |
| SV-270693 | The banner text in `banner-message-text` | `banner-message-enable=true` in `/etc/dconf/db/local.d/*`, and no banner text; not applicable when `/usr/share/xsessions` is missing | The banner text; requires gdm3 |
| SV-270694 | `/etc/profile.d/ssh_confirm.sh` matches the script | The file equals the `ssh_ack_script_content` input exactly, a copy without the check text's indentation | Compared word by word |
| SV-270695 | `AllowUnauthenticated` set to true is a finding | Every `AllowUnauthenticated` line, comments included, must be `"false"` | Uncommented lines must be a false value (section 4.16) |
| SV-270696, SV-270697, SV-270701, SV-270702 | `find` without `-L` | `find -L`, which follows links, so `/lib` is read through its link | Links not followed |
| SV-270698 | `find` below the four directories | The four directories themselves | Every directory below them |
| SV-270700 | `find` below `/lib`, `/usr/lib`, and `/lib64` | Each of the three directories, group-owned by an account in the `required_system_accounts` input | Every directory below them |
| SV-270703 | Owner-executable files, groups filtered by `awk` | Every file not group-owned by root, setgid files skipped | Owner-executable files, the `awk` groups allowed |
| SV-270705 | `enforcing = 1`, and a `password requisite pam_pwquality.so` line whose `retry` is not 0 or above 3 | libpam-pwquality installed, `enforcing` 1, and the line exactly `password requisite pam_pwquality.so retry=3` | `enforcing` 1, and a line with `retry` 1 to 3 or unset (section 4.9) |
| SV-270706 | `pam_faildelay` `delay` 4000000 or more | An `auth required` line with `delay` equal to the `login_prompt_delay` input, 4 seconds (4000000) by default | Any `auth` line for `pam_faildelay.so` with `delay` 4000000 or more |
| SV-270707 | `egrep -iR '!authenticate'` in `/etc/sudoers` and `/etc/sudoers.d/` | `!authenticate` in the `Defaults` of the `sudoers_config_files` input; not applicable in containers without sudo | Any line, comments included, any letter case |
| SV-270708, SV-270709, SV-270717, SV-270742 | Each keyword in `sshd_config*`, or `sshd_config` for SV-270717 | InSpec's `sshd_active_config`; not applicable in containers without openssh-server | Every line in the files, and the lines agree |
| SV-270711 | `gsettings get` of `logout` is `['']` | Not applicable without Xorg; greps `/etc/dconf/db/local.d/` for `logout=''` | `gsettings`, requiring gnome-shell |
| SV-270712 | `ctrl-alt-del.target` masked | The unit not enabled and not running | `systemctl is-enabled` reports `masked` |
| SV-270713 | `awk -F: '!$2 {print $1}' /etc/shadow` prints nothing | The same, less the accounts in the `users_allowed_blank_passwords` input, empty by default | Every account; no exceptions |
| SV-270714 | `grep nullok` in both files | `grep -i nullok`, reading `common-auth` twice, so each finding appears twice | Each file read once, any letter case |
| SV-270716 | `UMASK 077` in `login.defs` | `UMASK` equals the `permissions_for_shells` input's `default_umask` | `UMASK 077` |
| SV-270718 | `install usb-storage /bin/false` and `blacklist usb-storage` in `/etc/modprobe.d/*` | The same greps, commented lines included; not applicable in containers | Uncommented lines (section 4.17) |
| SV-270719 | Firewall rules match the site's PPSM CLSA and the PPSM CAL | ufw active; the rule listing skipped as a manual check | In `data/review.json` (section 4.4); SV-270655 checks that ufw is active |
| SV-270720 | No duplicate UIDs among interactive accounts | No duplicate UIDs among accounts with UID 1000 or more | No duplicate UIDs among accounts whose shell is in `/etc/shells`, UID 0 included |
| SV-270721 | A `pam_pkcs11.so` line in `common-auth` | libpam-pkcs11 installed, and the exact line `auth [success=2 default=ignore] pam_pkcs11.so`; not applicable in containers and with the `pki_disabled` input | Any `auth` line for `pam_pkcs11.so` |
| SV-270723 | A `cert_policy` line with `ocsp_on` in the `pkcs11_module opensc` block | `cert_policy` anywhere in the file includes `ocsp_on` | Only the `opensc` block, as the check text's `awk` reads it |
| SV-270724 | `passwd -S root` reports `L` | `passwd -S root` reports `L`, and root's hash in `/etc/shadow` starts with `!` or `*` | `passwd -S root` |
| SV-270725 | `sha512` on the `pam_unix.so` line and `rounds` 100000 or more | The line `password [success=1 default=ignore] pam_unix.so obscure sha512 shadow` with `rounds` at least the `password_hash_rounds` input, 5000 by default | Any `password` line for `pam_unix.so` with `sha512` and `rounds` 100000 or more |
| SV-270726, SV-270727, SV-270728 | The credit is set and at most -1 | Set exactly once and below 0 | Every line at most -1, and the lines agree |
| SV-270729 | `difok` at least 8 in `pwquality.conf` | Also greps `/etc/security/pwquality.conf/*.conf`, a path that cannot exist, and fails when set more than once | `pwquality.conf`; every line at least 8, and the lines agree |
| SV-270730 | `PASS_MIN_DAYS` less than 1 is a finding | `PASS_MIN_DAYS` at most the input, so 0 passes | At least 1 |
| SV-270731 | `PASS_MAX_DAYS` less than 60 is a finding (section 4.7) | At most the input, 60, so -1 passes | 1 to 60 |
| SV-270733 | `ocredit` greater than -1 is a finding | Set exactly once and at most 0, so 0 passes | Every line at most -1, and the lines agree |
| SV-270734 | `offline_credentials_expiration = 1` in `sssd.conf` and `conf.d/*.conf`; not applicable without smart card authentication | `sssd.conf` only, passing too when `cache_credentials = true` is absent; skipped when the `smart_card_enabled` input is set, the reverse of the check text | Both places, conflicting values a finding; requires libpam-pkcs11 (section 4.17) |
| SV-270735 | `pam` in `services`, `pam_cert_auth = True`, `certificate_verification` with `ca` | Not applicable in containers and when the `pki_disabled` input is set; reads the file as INI, with `ca_cert` in a `domain/` section | The three lines anywhere in the file (section 4.8) |
| SV-270736 | `grep -i ldap_user_certificate` | Not applicable in containers; the value `userCertificate;binary` in that letter case | The line, in any letter case |
| SV-270737 | `cert_policy` in the `pkcs11_module opensc` block includes `ca` | `use_pkcs11_module` set, and `cert_policy` anywhere includes `ca`; not applicable with the `pki_disabled` input | The `opensc` block (section 4.10) |
| SV-270738 | `cert_policy` includes `crl_auto` or `crl_offline`; not applicable without smart card authentication | The same; not applicable with the `pki_disabled` input | Requires libpam-pkcs11 (section 4.10) |
| SV-270739 | `ENCRYPT_METHOD SHA512` in `login.defs` | Every password hash in `/etc/shadow` starts with `$6$` | `login.defs`, as the check text reads it |
| SV-270743 | `ClientAliveInterval` 600 or less | Equal to the `sshd_config_values` input; in containers, only that openssh-server is installed when the `allow_container_openssh_server` input allows it | 1 to 600 (section 4.28) |
| SV-270745 | A certificate whose subject matches DOD ROOT CA | Every certificate's SHA-256 fingerprint matches the `allowed_ca_fingerprints_regex` input | A DoD root subject (section 4.18) |
| SV-270746 | An active kdump-tools service is a finding unless documented | kdump-tools not enabled, not running, and masked | In `data/review.json` (section 4.4) |
| SV-270747 | Every partition but boot ones listed in `/etc/crypttab` | Every device `blkid` lists is `crypto_LUKS`, except `/dev/mapper` devices and the `luks_exceptions` input; not applicable with the `data_at_rest_exempt` input | Partitions compared with `/etc/crypttab` (section 4.12) |
| SV-270748 | The sudo group holds only users who need it | The sudo group's members include the `sudo_accounts` input, or it has none | In `data/review.json` (section 4.4) |
| SV-270749, SV-270753, SV-270772 | `sysctl` and the saved values in the files the check text lists | Not applicable in containers; reads `systemd-sysctl --cat-config` and requires a saved line with the value | The running value, and the saved values in the listed files (section 4.24) |
| SV-270750 | `find /` | `find / -xdev`, the root file system only | Every file system below `/` |
| SV-270751 | A `server` line, and `maxpoll` 16 or less, in `/etc/chrony*` | `/etc/chrony.conf` only, a path Ubuntu does not use; `server` must match the `authoritative_timeserver` input | `/etc/chrony*`; the server's authority is for a person (section 4.19) |
| SV-270752 | `makestep 1 -1` in `chrony.conf` | The same, and `timedatectl` reports NTP active and the clock synchronized | `makestep` only |
| SV-270754 | Every listening port has `LIMIT` or `DENY`, and ufw is active | Skipped as a manual review | ufw active, and a rule for each listening TCP port (section 4.13) |
| SV-270755 | `/sys/class/net/*/wireless`; not applicable without a wireless adapter | `nmcli device` shows no connected wifi, when the `wifi_hardware` input is set; otherwise not applicable | `/sys/class/net/*/wireless` (section 4.33) |
| SV-270758 to SV-270760 | `stat` of `/usr/bin/journalctl` | Not applicable in containers | The file as it is |
| SV-270761 to SV-270764 | `find /run/log/journal /var/log/journal -type d` or `-type f` | Not applicable in containers; `find -L`, which follows links | lstat, links not followed, as the check text's `find` |
| SV-270767 | `/var/log` 0755 or less; not applicable while rsyslog is enabled and active | `/var/log` 0755 or less, with no rsyslog exception | The mode, unless rsyslog is enabled and active (section 4.26) |
| SV-270768 | `/var/log/syslog` group-owned by adm | Group adm, or the file missing; not applicable in containers | Group adm; a missing file is a finding (section 4.27) |
| SV-270771 | `dmesg` shows NX active, or `flags` has `nx` | `dmesg` shows NX active | `flags` has `nx` (section 4.14) |
| SV-270775 | `audit.rules`, `rules.d/*`, and `auditd.conf` 0640 or less | The same files, missing ones skipped, and only regular files in `rules.d`; not applicable in containers | Every entry the paths name; a missing file is a finding |
| SV-270776 | `audit.rules`, `rules.d/*`, and `auditd.conf` owned by root | Every `*.rules` and `*.conf` file under `/etc/audit`, and the files in `rules.d`; skipped when there are none; not applicable in containers | The check text's paths; a missing file is a finding |
| SV-270777 | `audit.rules`, `rules.d/*`, and `auditd.conf` group-owned by root | The audit log file that `auditd.conf` names is group-owned by one of the `admin_groups` input | The check text's files, group root |
| SV-270780 to SV-270789 | The rules in the check text; the `-k` key is arbitrary | Not applicable in containers; each rule's key must match the profile's `audit_rule_keynames` input | The rules, keys ignored |
| SV-270784 | Rules for `auid>=1000` and for `auid=0` | Rules whose fields, taken together, include `auid>=1000` and `auid!=-1`; no `auid=0` rule | Both rules, for each architecture |
| SV-270787 | Rules for failures with `-EPERM` and with `-EACCES` | Rules for the syscalls with `auid>=1000` and `auid!=-1`; no `exit` condition | Both rules, for each architecture |
| SV-270790 to SV-270799 | The rules in the check text; the `-k` key is arbitrary | Not applicable in containers; each rule's key must match the profile's `audit_rule_keynames` input | The rules, keys ignored |
| SV-270798 | A rule for `/usr/bin/passwd` | A rule for `/usr/bin/gpasswd`, the command SV-270800 covers | A rule for `/usr/bin/passwd` |
| SV-270800 to SV-270809 | The rules in the check text; the `-k` key is arbitrary | Not applicable in containers; each rule's key must match the profile's `audit_rule_keynames` input | The rules, keys ignored |
| SV-270810 to SV-270815, SV-274870 | The rules in the check text; the `-k` key is arbitrary | Not applicable in containers; each rule's key must match the profile's `audit_rule_keynames` input | The rules, keys ignored |
| SV-270817 | A weekly cron script offloads audit logs to external media | The `audit_offload_script` input exists, is executable, and is not empty; not applicable in containers and with the `airgapped_system` input | In `data/review.json` (section 4.4) |
| SV-270820 | `timedatectl status` shows UTC or GMT | `timedatectl status` output matches `UTC` or `GMT` anywhere | The `/etc/localtime` link names a UTC or GMT zone (section 4.31) |
| SV-270821 | The audit tools, `/sbin/audispd*` included, 0755 or less | The `audit_tools` input, without `audispd*`; not applicable in containers | The check text's paths |
| SV-270822 | `stat` on each audit tool | Tools that do not exist are skipped | A missing tool is reported missing; `/sbin/audispd*` matching nothing selects nothing |
| SV-270823 | Each audit tool group-owned by root | Each audit tool owned by root, the user, not the group | Group-owned by root |
| SV-270824 | `find … -perm /022 -type d` | `find -L`, following links | Links are not followed (section 3.10) |
| SV-270827 | Every file in the audit log directory, mode 0600 or less | Only the `log_file` file | Every file in /var/log/audit (section 4.21) |
| SV-270828 | Every file in the audit log directory owned by root | Only the `log_file` file | Every file in /var/log/audit (section 4.21) |
| SV-270829 | `log_group = root`, and every file in the audit log directory group-owned by root | The `log_file` file's group in the `admin_groups` input, `root` by default; `log_group` not read | `log_group` root, and every file in /var/log/audit (section 4.21) |
| SV-270830 | The directory of `log_file`, mode 0750 or less | The directory of `log_file` | /var/log/audit (section 4.21) |
| SV-270831 | A selection line for each audit tool in `aide.conf` | The same six tools, when the `file_integrity_tool` input is `aide` | The six tools |
| SV-274868 | `NOPASSWD` entries not documented with the ISSO | `NOPASSWD` rules, less the `passwordless_admins` input | In `data/review.json` (section 4.4) |
| SV-274869 | No `ALL ALL=(ALL) ALL` or `ALL ALL=(ALL:ALL) ALL` | The same rules parsed by InSpec's `sudoers`; not applicable when sudo is not installed | Matching lines in `/etc/sudoers` and `/etc/sudoers.d` (section 4.20) |
| SV-274871 | `gsettings writable` of `picture-uri` is false | Not applicable in containers; requires `picture-uri=''` and its lock in the `local` database files | `gsettings writable` |
| SV-274872, SV-274873 | `gsettings writable` of the key is false | Not applicable in containers; requires the lock in `/etc/dconf/db/local.d/locks/00-security-settings-lock` | `gsettings writable` |

MITRE also marks SV-270649 to SV-270666, SV-270672, SV-270673, and SV-270674 not applicable inside containers, except SV-270661, and SV-270665 only when openssh-server is not installed. It marks SV-270705, SV-270706, SV-270722, SV-270723, SV-270737, SV-270738, SV-270741, SV-270744, SV-270747, SV-270752, SV-270754, SV-270771, SV-270820, SV-270822, SV-270823, SV-270827 to SV-270830, SV-270831, SV-270832, and SV-279938 not applicable inside containers too. The check text has no container exception, and this skill audits the machine it runs on as it is.

## 6. Adding a control

1. From the skill directory containing `SKILL.md`, follow the [prerequisites](../SKILL.md#1-prerequisites) to prepare `.venv`. Copy the control text and tags from the MITRE source for the catalog release. Keep each rule ID in one file, in rule ID order.
2. For a control that requires human judgment, add a [manual entry](#23-review) to [review.json](review.json) with its `reason`. Omit `checks`, `requires_package` and `not_applicable_service`. Update the [manual list](#44-controls-a-person-checks) and verify the reason against the source. The CLI does not read this file.
3. For an automated control, add an [entry](#22-controls) to [controls.json](controls.json) and update the [automated list](#4-controls). Choose [checks](#3-kinds-of-check) that implement `check_text`. Set `requires_package` or `not_applicable_service` only when the written check specifies that exemption.
4. Follow [Activate and test](../SKILL.md#21-activate-and-test) from the same directory. Once the tests pass, use [Show controls](../SKILL.md#22-show-controls) to validate the automated catalog offline. This step needs no elevated privileges.
5. Only for a separately authorized assessment, confirm the [host prerequisites](../SKILL.md#14-audit-host) and follow the [audit procedure](../SKILL.md#6-procedure) for the selected automated rule ID. Compare its result with the manual procedure in `check_text`.

A control no kind can test needs a new kind: a new class in the family file in `scripts/classes/`, an entry in `Auditor.CHECKS` in `auditor.py`, and a `$defs` entry in the schema, referenced from `checks`.
