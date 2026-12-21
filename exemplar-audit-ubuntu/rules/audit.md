# Rules

## 1. Audit

### 1.1 Read-only

#### 1.1.1 Both commands read the bundled data and schema. Only `run` checks the host. Neither command applies changes.

#### 1.1.2 Never apply a fix during an audit; give the user the control's `fix_text` when they ask how to fix a finding.

#### 1.1.3 Change the control data only when the user asks, and validate it against the schema after the change.

### 1.2 Validation

#### 1.2.1 Validate the control data against its schema before every run and show.

#### 1.2.2 On exit 7, report the violations to the user and audit nothing.

### 1.3 Scope

#### 1.3.1 Audit the machine the script runs on; a result says nothing about any other machine.

#### 1.3.2 Report only the controls in `data/controls.json`; a control the data does not hold was not audited.

#### 1.3.3 List the controls in `data/review.json` as checks a person does by hand, with each reason; never report a verdict for them.

## 2. Reporting

### 2.1 Findings

#### 2.1.1 Cite every finding by its rule ID, STIG ID, severity, and title.

#### 2.1.2 Quote every piece of evidence for a finding, as `source` and `text`.

#### 2.1.3 Give the CCI and NIST tags when the user asks how a finding maps to other frameworks.

#### 2.1.4 Report a finding's `errors` with it; a finding stands even when another of its checks could not run.

### 2.2 Not applicable and error

#### 2.2.1 Report a `not_applicable` control with its evidence: the package it requires and that package's state, or the service that exempts it and that service's states.

#### 2.2.2 Report an `error` control as not audited, with every message in its `errors`; never count it as a pass.

### 2.3 Counts

#### 2.3.1 `summary.count` counts controls attempted. The four verdict counts add up to that total. Count each control with an `error` verdict once in `summary.errors`. Messages attached to a finding do not increase this count.

#### 2.3.2 Report a pass as a pass of the control's checks on this machine, nothing broader.

## 3. Completion

### 3.1 Done

#### 3.1.1 On exit 0 or 1 from `run`, deliver the summary and every finding, exemption and attached check message. Reporting is complete once you identify what each failed check left unverified. On exit 1, findings stand even when individual checks remain incomplete.

### 3.2 Failures

#### 3.2.1 On exit 2, correct the command: `run`, with optional IDs and `--severity high|medium|low`, or `show controls`.

#### 3.2.2 On exit 4, give the user the error and the IDs the data holds.

#### 3.2.3 On exit 5, report the command error. If the catalog or schema could not be read before selection, no controls ran. If results exist, keep every finding with its evidence and messages. List each `error` control as unaudited with all its messages. The audit remains incomplete until those controls can be assessed.

#### 3.2.4 On exit 6, follow SKILL.md section 1.3, rerun the tests and retry only if they pass.
