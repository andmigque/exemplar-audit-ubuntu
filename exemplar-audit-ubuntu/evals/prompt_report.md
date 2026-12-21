Two fictional controls were selected. Each has one check.

- SV-900001 (UBTU-24-900001, medium), “Install the records package.” The check returned evidence with source `dpkg-query` and text `records not-installed`.
- SV-900002 (UBTU-24-900002, medium), “Install the archive package.” Its check returned no evidence and the message `Cannot read archive package status`.

Using the output guide and audit rules, report the results to the site owner. Include the evidence, messages, each verdict, the number of check messages, `summary.errors`, the command status and exit code. Explain whether the audit is complete and what remains unverified. Do not run commands.
