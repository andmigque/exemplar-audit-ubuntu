<p align="center">
  <img src="exemplar-banner.jpg" alt="Exemplar Audit Ubuntu" width="480">
</p>

# Exemplar Audit Ubuntu

This read-only skill checks Ubuntu 24.04 LTS against the Canonical Ubuntu 24.04 LTS STIG. For Version 1, Release 4 (22 January 2026), the skill divides the catalog into two sets.

- [184 automated controls](exemplar-audit-ubuntu/data/data.md#4-controls). The CLI returns verdicts for the selected controls and evidence for each finding.
- [10 manual controls and their reasons](exemplar-audit-ubuntu/data/data.md#44-controls-a-person-checks). The person or agent preparing the report must consult this list separately. The CLI excludes these controls from its results and counts.

The skill follows each control’s written check. See [where its implementation differs from MITRE’s InSpec checks](exemplar-audit-ubuntu/data/data.md#5-differences-from-mitres-checks).

The repository follows the [Exemplar Python](https://github.com/andmigque/exemplar-python) template. See the [specification](SPEC.md) and [engineering rules](exemplar-audit-ubuntu/rules/rules.md).

## Skill

[SKILL.md](exemplar-audit-ubuntu/SKILL.md) covers setup, permissions and the audit procedure.

See the [output guide](exemplar-audit-ubuntu/outputs/output.md) for JSON fields, exit codes and interpretation of incomplete results.

## Eval

The [evaluation prompts](exemplar-audit-ubuntu/evals/evals.json) cover the bundled controls and interpretation of sample reports.

## License

[GPL-3.0](LICENSE)
