<p align="center">
  <img src="exemplar-banner.jpg" alt="Exemplar Python" width="480">
</p>

# Exemplar Audit Ubuntu

This is an exemplar python repository: [exemplar-python](https://github.com/andmigque/exemplar-python).

This is a skill to assist engineers in auditing an Ubuntu 24.04 LTS machine against the MITRE Ubuntu 24.04 STIG.

The code in this skill abstracts validating the STIG controls and checking the machine against them down to a single python command:

```bash
python3 scripts/audit_cli.py run
```

The audit only reads; it changes nothing on the machine.

## Skill

Use the [exemplar-audit-ubuntu](exemplar-audit-ubuntu/SKILL.md) skill to audit Ubuntu 24.04 LTS and report each finding with its evidence.

## License

[GPL-3.0](LICENSE)
