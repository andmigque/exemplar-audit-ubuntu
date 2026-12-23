<p align="center">
  <img src="exemplar-logo.svg" alt="Exemplar Audit Ubuntu" height=“150” width="150">
</p>

# Exemplar Audit Ubuntu

This read-only skill checks Ubuntu 24.04 LTS against the automated controls in MITRE’s Ubuntu 24.04 STIG baseline. It reports evidence for each finding and lists [controls requiring human review](exemplar-audit-ubuntu/data/data.md) separately.

The repository follows the [Exemplar Python](https://github.com/andmigque/exemplar-python) template. See the [specification](SPEC.md) and [engineering rules](exemplar-audit-ubuntu/rules/rules.md).

## Skill

[SKILL.md](exemplar-audit-ubuntu/SKILL.md) covers setup, permissions and the audit procedure.

See the [output guide](exemplar-audit-ubuntu/outputs/output.md) for JSON fields, exit codes and interpretation of incomplete results.

## Eval

The [evaluation prompts](exemplar-audit-ubuntu/evals/evals.json) cover the bundled controls and interpretation of sample reports.

## License

[GPL-3.0](LICENSE)
