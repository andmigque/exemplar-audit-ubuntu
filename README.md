<p align="center">
  <img src="exemplar-banner.jpg" alt="Exemplar Audit Ubuntu" width="480">
</p>

# Exemplar Audit Ubuntu

This read-only skill checks Ubuntu 24.04 LTS against the automated controls in MITRE’s Ubuntu 24.04 STIG baseline. It reports evidence for each finding and lists [controls requiring human review](exemplar-audit-ubuntu/data/data.md) separately.

The repository follows the [Exemplar Python](https://github.com/andmigque/exemplar-python) template. See the [specification](SPEC.md) and [engineering rules](exemplar-audit-ubuntu/rules/rules.md).

## Skill

From the repository root, open the skill folder and follow the [setup and procedure](exemplar-audit-ubuntu/SKILL.md).

```bash
cd exemplar-audit-ubuntu
```

After setup, inspect the bundled control definitions without auditing the host.

```bash
python3 scripts/audit_cli.py show controls
```

Run the audit on the Ubuntu machine with the permissions described in the skill.

```bash
python3 scripts/audit_cli.py run
```

See the [output guide](exemplar-audit-ubuntu/outputs/output.md) for JSON fields, exit codes and interpretation of incomplete results.

## Eval

Run `python3 -m unittest` from the skill folder. The [evaluation prompts](exemplar-audit-ubuntu/evals/evals.json) cover the bundled controls and interpretation of sample reports.

## License

[GPL-3.0](LICENSE)
