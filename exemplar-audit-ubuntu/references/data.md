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

Each kind is one class in `scripts/classes/`, in the file for its family: `files.py`, `packages.py`, `services.py`, `tools.py`, `settings.py`, `audit.py`, `metadata.py`, `desktop.py`, `kernel.py`, `lines.py`, or `certificates.py`. Commands run without a shell, with their arguments fixed in the class; the data supplies only names and paths.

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

`file_lacks`, `file_contains`, `setting`, and `file_lines` read `files`, and `certificate_subject` reads `paths`, as `grep -r` reads them. A path with `*`, `?`, or `[` is a glob and names every path it matches, sorted. A directory names every file below it; links to directories are not followed. Any other path names itself. So `/etc/ssh/sshd_config*` reads `sshd_config` and every file in `sshd_config.d`.

### 3.15 file_lines

| Field | Value |
|---|---|
| `files` | Absolute paths, globs, or directories to read (section 3.14) |
| `select` | A Python regular expression that picks the lines to judge |
| `pattern` | A Python regular expression every selected line must match |
| `required` | Optional, `true` by default. With `false`, no selected line passes |

Both expressions are searched anywhere in each line, as `grep -E` finds them, and are case sensitive unless they start with `(?i)`. Comment lines are lines like any other, so `select` skips them itself, as `^[^#]*` does.

A finding for each selected line that `pattern` does not match, as `grep select | grep -v pattern` lists them, and, when required, once when no line is selected. A missing file has no lines. An unreadable file is an error. Use it where a check text requires every line of a kind to hold a value, such as `audit=1` on each `linux` line of `grub.cfg`.

### 3.16 certificate_subject

| Field | Value |
|---|---|
| `paths` | Absolute paths, globs, or directories to read (section 3.14) |
| `subject` | A Python regular expression, searched in each certificate's subject |

Reads every PEM certificate (`-----BEGIN CERTIFICATE-----`) in every file and decodes its subject from the certificate's DER. The subject is written as RFC 4514 and `openssl x509 -subject -nameopt RFC2253` write it, most specific attribute first, such as `CN=DoD Root CA 3,OU=PKI,OU=DoD,O=U.S. Government,C=US`. The issuer is not read, so a certificate a DoD root issued does not match a DoD root's subject.

A finding when no subject matches. Files without a certificate, such as the Java keystore in `/etc/ssl/certs/java`, and links that point nowhere are skipped; an unreadable file is an error. The expression must compile, or the run stops with exit 7.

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
| SV-270670 | UBTU-24-100850 | medium | | `setting` `Ciphers` equals the four FIPS ciphers in /etc/ssh/ssh_config* |
| SV-270671 | UBTU-24-100860 | medium | | `setting` `MACs` equals the four FIPS MACs in /etc/ssh/ssh_config* |
| SV-270676 | UBTU-24-102010 | medium | | `file_lines` `audit=1` on every `GRUB_CMDLINE_LINUX` line of /etc/default/grub and every `linux` line of /boot/grub/grub.cfg |
| SV-270677 | UBTU-24-200000 | low | | `file_lines` `maxlogins` 10 or less in /etc/security/limits.conf and /etc/security/limits.d/*.conf |
| SV-270679 | UBTU-24-200040 | medium | gnome-shell | `file_contains` the `automount-open` lock in /etc/dconf/db/*.d/locks |
| SV-270680 | UBTU-24-200060 | medium | | `file_lines` `TMOUT` set and not 0 in /etc/bash.bashrc and /etc/profile.d/* |
| SV-270681 | UBTU-24-200090 | medium | | `file_contains` `auth.*`, `authpriv.*`, and `daemon.*` in /etc/rsyslog.* |
| SV-270695 | UBTU-24-300001 | low | | `file_lines` no `AllowUnauthenticated` set to anything but false in /etc/apt/apt.conf.d |
| SV-270707 | UBTU-24-300021 | medium | | `file_lacks` `!authenticate` in /etc/sudoers and /etc/sudoers.d |
| SV-270714 | UBTU-24-300028 | high | | `file_lacks` `nullok` in /etc/pam.d/common-password and /etc/pam.d/common-auth |
| SV-270716 | UBTU-24-300030 | medium | | `setting` UMASK 077 in /etc/login.defs |
| SV-270718 | UBTU-24-300039 | medium | | `file_contains` `install usb-storage /bin/false` and `blacklist usb-storage` in /etc/modprobe.d/* |
| SV-270721 | UBTU-24-400020 | medium | | `file_contains` an `auth` line for `pam_pkcs11.so` in /etc/pam.d/common-auth |
| SV-270734 | UBTU-24-400340 | low | libpam-pkcs11 | `setting` offline_credentials_expiration 1 in /etc/sssd/sssd.conf and /etc/sssd/conf.d/*.conf |
| SV-270745 | UBTU-24-600060 | medium | | `certificate_subject` `CN=DoD Root CA` in /etc/ssl/certs |
| SV-270751 | UBTU-24-600160 | low | | `file_contains` a `server` line, and `file_lines` `maxpoll` 16 or less on every `server` and `pool` line, in /etc/chrony* |
| SV-274869 | UBTU-24-300019 | medium | | `file_lines` no `ALL ALL=(ALL) ALL` or `ALL ALL=(ALL:ALL) ALL` line in /etc/sudoers and /etc/sudoers.d |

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
| SV-274868 | UBTU-24-300020 | medium | A `NOPASSWD` entry is a finding only when it is not documented with the ISSO as an administrative group using MFA |
| SV-278917 | UBTU-24-700400 | high | Vendor support depends on Canonical's support schedule |

### 4.5 The automount lock

SV-270679's check text reads the locks of the dconf database that `/etc/dconf/profile/user` names, `local` in its example. This skill reads the locks of every database in `/etc/dconf/db/*.d/locks`, so a lock in any system database passes. It requires gnome-shell, the GNOME desktop, because the check text makes the control not applicable without a graphical user interface.

### 4.6 Lines that must all hold a value

SV-270676 needs `audit=1` on every `GRUB_CMDLINE_LINUX` and `GRUB_CMDLINE_LINUX_DEFAULT` line and every `linux` line of `grub.cfg`; a missing file or a file with no such line is a finding. SV-270677 needs every uncommented `maxlogins` line in the limits files to be 10 or less, and at least one. SV-270680 needs at least one uncommented `TMOUT=` line, and none set to 0. SV-270695 passes with no `AllowUnauthenticated` line; a line that is not commented with `#` or `//` must set it to one of APT's false values: `false`, `no`, `off`, `without`, `disable`, or `0`.

### 4.7 USB storage and smart cards

SV-270718 reads `/etc/modprobe.d/*`, as its check text's `grep` does, and needs both an `install usb-storage /bin/false` line and a `blacklist usb-storage` line, uncommented; `blacklist` matches in any letter case, as `grep -i` finds it. SV-270734 requires libpam-pkcs11, as SV-270738 does: its check text makes it not applicable without smart card authentication, and pam_pkcs11 is the smart card module SV-270721 requires.

### 4.8 DoD root certificates

SV-270745's check text asks for a certificate in `/etc/ssl/certs` whose subject matches "DOD ROOT CA". Its example command, `grep -ir DOD`, searches the PEM text, where a certificate's names are base64 and a short word such as `DOD` can appear by chance. So the check decodes each certificate's subject and needs a `CN` that starts with `DoD Root CA`, in any letter case (section 3.16).

### 4.9 Time servers

SV-270751 reads `/etc/chrony*`, as its check text's `grep -ir` does, so `chrony.conf` and the files in `/etc/chrony` count. It needs a `server` line, and every `server` and `pool` line must set `maxpoll` 16 or less. Whether the server is an authoritative DoD time source is the site's to say; a person checks the name the evidence shows. The check text makes the control not applicable on a system that is not networked; a person applies that exemption.

### 4.10 Sudo for everyone

SV-274869 is a finding for each uncommented line that grants `ALL ALL=(ALL) ALL` or `ALL ALL=(ALL:ALL) ALL`, in any letter case and spacing. Its `file_lines` pattern, `(?!)`, matches nothing, so every selected line is reported, and `required` is false, so no such line passes.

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
| SV-270670 | `Ciphers` in `/etc/ssh/ssh_config*`, the SSH client | `Ciphers` in `sshd_config`, the SSH server; not applicable when the `disable_fips` input is set, and skipped in containers | The client files |
| SV-270671 | `MACs` in `/etc/ssh/ssh_config*`, the SSH client | `sshd -T` and `MACs` in `sshd_config`, the SSH server; not applicable in containers without sshd | The client files |
| SV-270676 | `audit=1` on every GRUB command line and `linux` line | Not applicable in containers | Every line (section 4.6) |
| SV-270677 | `maxlogins` 10 or less | Not applicable in containers; requires a `* hard maxlogins 10` line | Every line 10 or less, any domain and type |
| SV-270679 | The lock in the profile's database | Not applicable in containers; requires gnome-shell or `/usr/bin/gnome-shell` | The lock in any database (section 4.5) |
| SV-270680 | `TMOUT` set and not 0 | Not applicable in containers; also at most the `system_activity_timeout` input, 600 | Set and not 0 |
| SV-270681 | `auth.*`, `authpriv.*`, and `daemon.*` logged | Not applicable in containers without openssh-server | All three |
| SV-270695 | `AllowUnauthenticated` set to true is a finding | Every `AllowUnauthenticated` line, comments included, must be `"false"` | Uncommented lines must be a false value (section 4.6) |
| SV-270707 | `egrep -iR '!authenticate'` in `/etc/sudoers` and `/etc/sudoers.d/` | `!authenticate` in the `Defaults` of the `sudoers_config_files` input; not applicable in containers without sudo | Any line, comments included, any letter case |
| SV-270714 | `grep nullok` in both files | `grep -i nullok`, reading `common-auth` twice, so each finding appears twice | Each file read once, any letter case |
| SV-270716 | `UMASK 077` in `login.defs` | `UMASK` equals the `permissions_for_shells` input's `default_umask` | `UMASK 077` |
| SV-270718 | `install usb-storage /bin/false` and `blacklist usb-storage` in `/etc/modprobe.d/*` | The same greps, commented lines included; not applicable in containers | Uncommented lines (section 4.7) |
| SV-270721 | A `pam_pkcs11.so` line in `common-auth` | libpam-pkcs11 installed, and the exact line `auth [success=2 default=ignore] pam_pkcs11.so`; not applicable in containers and with the `pki_disabled` input | Any `auth` line for `pam_pkcs11.so` |
| SV-270734 | `offline_credentials_expiration = 1` in `sssd.conf` and `conf.d/*.conf`; not applicable without smart card authentication | `sssd.conf` only, passing too when `cache_credentials = true` is absent; skipped when the `smart_card_enabled` input is set, the reverse of the check text | Both places, conflicting values a finding; requires libpam-pkcs11 (section 4.7) |
| SV-270745 | A certificate whose subject matches DOD ROOT CA | Every certificate's SHA-256 fingerprint matches the `allowed_ca_fingerprints_regex` input | A DoD root subject (section 4.8) |
| SV-270751 | A `server` line, and `maxpoll` 16 or less, in `/etc/chrony*` | `/etc/chrony.conf` only, a path Ubuntu does not use; `server` must match the `authoritative_timeserver` input | `/etc/chrony*`; the server's authority is for a person (section 4.9) |
| SV-274868 | `NOPASSWD` entries not documented with the ISSO | `NOPASSWD` rules, less the `passwordless_admins` input | In `config/review.json` (section 4.4) |
| SV-274869 | No `ALL ALL=(ALL) ALL` or `ALL ALL=(ALL:ALL) ALL` | The same rules parsed by InSpec's `sudoers`; not applicable when sudo is not installed | Matching lines in `/etc/sudoers` and `/etc/sudoers.d` (section 4.10) |

MITRE also marks SV-270649 to SV-270665 not applicable inside containers, except SV-270661, and SV-270665 only when openssh-server is not installed. The check text has no container exception, and this skill audits the machine it runs on as it is.

## 6. Adding a control

1. Copy its text and tags from the MITRE control file into a new entry in `config/controls.json`, in rule ID order. If its check text ends in a judgment the machine cannot make, put the entry in `config/review.json` instead, with a `reason` and without `checks`, and add it to section 4.4.
2. Write its `checks` with existing kinds that test what its `check_text` tests. Add `requires_package` only when the check text says the control is not applicable without that package.
3. Run `python3 scripts/audit_cli.py run <rule ID>` and compare the result with the manual check in `check_text`, run by hand.

A control no kind can test needs a new kind: a new class in the family file in `scripts/classes/`, an entry in `Auditor.CHECKS` in `auditor.py`, and a `$defs` entry in the schema, referenced from `checks`.
