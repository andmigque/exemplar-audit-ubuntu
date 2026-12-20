# Exemplar Python Specification

This specification describes the requirements an [exemplar-python](https://github.com/andmigque/exemplar-python) repository **MUST** conform to.

- [1. Definitions](#1-definitions)
- [2. Community Standards](#2-community-standards)
- [3. Secure Software Development Life Cycle Practice](#3-secure-software-development-life-cycle-practice)
  - [3.1 Planning](#31-planning)
  - [3.2 Analysis](#32-analysis)
  - [3.3 Design](#33-design)
  - [3.4 Development](#34-development)
  - [3.5 Testing](#35-testing)
  - [3.6 Deployment](#36-deployment)
  - [3.7 Maintenance](#37-maintenance)
  - [3.8 All Phases](#38-all-phases)
- [4. Specification](#4-specification)
- [5. Requirements](#5-requirements)
- [6. Sources](#6-sources)

## 1. Definitions

| # | Abbreviation | Definition |
| --- | --- | --- |
| 1.1 | NIST | National Institute of Standards and Technology |
| 1.2 | SP | Special Publication |
| 1.3 | SDLC | Software Development Life Cycle |
| 1.4 | PO | Prepare the Organization |
| 1.5 | PS | Protect the Software |
| 1.6 | PW | Produce Well-Secured Software |
| 1.7 | RV | Respond to Vulnerabilities |
| 1.8 | RFC | Request for Comments |
| 1.9 | semver | Semantic Versioning |
| 1.10 | JSON | JavaScript Object Notation |
| 1.11 | RPC | Remote Procedure Call |
| 1.12 | GPT | Generative Pre-trained Transformer |
| 1.13 | ISO | International Organization for Standardization |

## 2. Community Standards

An exemplar-python repository conforms to [GitHub community standards][5].

| # | File | Purpose |
| --- | --- | --- |
| 2.1 | `README.md` | A README file tells other people why your project is useful, what they can do with your project, and how they can use it. |
| 2.2 | `CODE_OF_CONDUCT.md` | A CODE_OF_CONDUCT file defines standards for how to engage in a community. |
| 2.3 | `CONTRIBUTING.md` | A CONTRIBUTING file communicates how people should contribute to your project. |
| 2.4 | `LICENSE` | A LICENSE file lets others freely use, change, and distribute the software. |
| 2.5 | `SECURITY.md` | A SECURITY file gives instructions on how to report a security vulnerability in your project. |
| 2.6 | `.github/ISSUE_TEMPLATE/` and `.github/PULL_REQUEST_TEMPLATE.md` | Issue and pull request templates customize and standardize the information you'd like contributors to include when they open issues and pull requests in your repository. |
| 2.7 | `ACCESSIBILITY.md` | An ACCESSIBILITY file describes a project's accessibility goals, known barriers, and reporting process. |

## 3. Secure Software Development Life Cycle Practice

This specification creates a hybrid Software Development Life Cycle by combining the 7 well known phases of the Software Development Life Cycle with [NIST's Secure Software Development Framework][1].

### 3.1 Planning

| # | Practice | Name |
| --- | --- | --- |
| 3.1.1 | [PO.1][1] | Define Security Requirements for Software Development |
| 3.1.2 | [PO.2][1] | Implement Roles and Responsibilities |
| 3.1.3 | [PO.4][1] | Define and Use Criteria for Software Security Checks |

### 3.2 Analysis

| # | Practice | Name |
| --- | --- | --- |
| 3.2.1 | [PO.1][1] | Define Security Requirements for Software Development |
| 3.2.2 | [PW.1][1] | Design Software to Meet Security Requirements and Mitigate Security Risks |

### 3.3 Design

| # | Practice | Name |
| --- | --- | --- |
| 3.3.1 | [PW.1][1] | Design Software to Meet Security Requirements and Mitigate Security Risks |
| 3.3.2 | [PW.2][1] | Review the Software Design to Verify Compliance with Security Requirements and Risk Information |

### 3.4 Development

| # | Practice | Name |
| --- | --- | --- |
| 3.4.1 | [PW.4][1] | Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality |
| 3.4.2 | [PW.5][1] | Create Source Code by Adhering to Secure Coding Practices |
| 3.4.3 | [PW.6][1] | Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security |

### 3.5 Testing

| # | Practice | Name |
| --- | --- | --- |
| 3.5.1 | [PW.7][1] | Review and/or Analyze Human-Readable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements |
| 3.5.2 | [PW.8][1] | Test Executable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements |

### 3.6 Deployment

| # | Practice | Name |
| --- | --- | --- |
| 3.6.1 | [PW.9][1] | Configure Software to Have Secure Settings by Default |
| 3.6.2 | [PS.2][1] | Provide a Mechanism for Verifying Software Release Integrity |
| 3.6.3 | [PS.3][1] | Archive and Protect Each Software Release |

### 3.7 Maintenance

| # | Practice | Name |
| --- | --- | --- |
| 3.7.1 | [RV.1][1] | Identify and Confirm Vulnerabilities on an Ongoing Basis |
| 3.7.2 | [RV.2][1] | Assess, Prioritize, and Remediate Vulnerabilities |
| 3.7.3 | [RV.3][1] | Analyze Vulnerabilities to Identify Their Root Causes |

### 3.8 All Phases

| # | Practice | Name |
| --- | --- | --- |
| 3.8.1 | [PO.3][1] | Implement Supporting Toolchains |
| 3.8.2 | [PO.5][1] | Implement and Maintain Secure Environments for Software Development |
| 3.8.3 | [PS.1][1] | Protect All Forms of Code from Unauthorized Access and Tampering |

## 4. Specification

The following markdown table format **MUST** be used to define specifications. The key words "MUST", "MUST NOT", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted as described in RFC 2119.

The SDLC phase is taken from 3.1 through 3.8. Each line item in the Specification table, read left to right, form a uniquely addressable requirement in the Specification.

| # | Keyword | Invariant | SDLC Phase |
| --- | --- | --- | --- |
| 4.1 | MUST | Limit this Specification to exemplar-python and its conformant repository invariants | Maintenance |
| 4.2 | MUST | Set one address on each invariant | Maintenance |
| 4.3 | MUST | Use addresses in place of restating invariants | Maintenance |
| 4.4 | MUST | Set a unique semver style address on every markdown element | Maintenance |

## 5. Requirements

...

| # | Keyword | Invariant | SDLC Phase |
| --- | --- | --- | --- |
| 5.1 | MUST | Contain a folder that conforms to the [Agent Skills specification][3] | Design |
| 5.2 | MUST NOT | Name a folder in the skill folder references, contrary to the [Agent Skills specification][3], to ensure specificity of intent | Design |
| 5.3 | MUST | Limit folders in the skill folder to `scripts/`, `rules/`, `data/`, `templates/`, `outputs/`, `schema/`, `tests/`, `evals/`, and `generated/` | Design |
| 5.4 | MUST | Write the SKILL.md file so that both the agent and the human can run it | Development |
| 5.5 | MUST | Pass the tests in `tests/` | Testing |
| 5.6 | SHOULD | Use only the Python standard library in scripts | Development |
| 5.7 | SHOULD | Conform to [iso-24495-plain-language specification][7] | Development |
| 5.8 | MUST | Place sources last in SKILL.md | Development |
| 5.9 | MUST | Name, in SKILL.md, each package outside the Python standard library that a script needs, the reason it is needed under [3.4.1](#34-development), and the exit status when it is missing | Development |
| 5.10 | MUST | Use the exemplar-banner.jpg in the repository's README.md banner | Maintenance |

## 6. Sources

6.1 [NIST SP 800-218][1]

6.2 [JSON-RPC 2.0 Specification][2]

6.3 [Agent Skills specification][3]

6.4 [Rethinking skills and prompts for GPT-6 Astra][4]

6.5 [Creating a default community health file][6]

6.6 [ISO 24495-1][7]

  [1]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf
  [2]: https://www.jsonrpc.org/specification
  [3]: https://agentskills.io/specification
  [4]: https://developers.openai.com/blog/rethinking-skills-and-prompts-for-gpt-6-astra
  [5]: https://docs.github.com/en/communities/setting-up-your-project-for-healthy-contributions/about-community-profiles-for-public-repositories
  [6]: https://docs.github.com/en/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file
  [7]: https://www.iso.org/standard/78907.html
