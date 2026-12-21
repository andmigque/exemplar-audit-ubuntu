# Rules

## 1. Readability

### 1.1 Operate on record objects

#### 1.1.1 Print in main

Do not use print statements outside the main method.

#### 1.1.2 Object oriented programming

Use object oriented programming.

#### 1.1.3 No text processing pipeline

Do not build a unix text processing pipeline.

### 1.2 Pure functions and side effects

#### 1.2.1 Pure functions

A pure function accepts input(s) and returns the same values for those input(s).

#### 1.2.2 Side effects

A side effect operates on state external to the function.

#### 1.2.3 Separate pure functions from side effects

Separate pure functions from side effect functions.

### 1.3 Private methods

#### 1.3.1 Comment private methods

Add a comment above each private method stating why it is private.

### 1.4 Main

#### 1.4.1 Execution order

Main calls each method directly, in execution order.

#### 1.4.2 CLI entry point

Define exactly one top-level `main()` in each `<name>_cli.py` file.

### 1.5 Single point of change

#### 1.5.1 One change, one place

Don't write code that makes us change multiple places for one change.

### 1.6 File size

#### 1.6.1 Line limit

Keep every file at 1,000 lines or fewer, as counted by `wc -l`.

#### 1.6.2 Role cohesion

Under the limit, keep one file. Group top-level declarations of the same role together within each file. Records, exceptions, classes, and main may appear in any group order.

#### 1.6.3 Split the file

When that file exceeds the limit, split it into `records.py`, `exceptions.py`, `classes.py`, and `<name>_cli.py`.

#### 1.6.4 Split a module into a package

When a module exceeds the limit, replace it with a package of the same name (`records/`, `exceptions/`, `classes/`, `cli/`), with one module per concern.

#### 1.6.5 Repeat at every depth

Apply 1.6.4 again inside each package, at every depth.

#### 1.6.6 Re-export from `__init__.py`

Each `__init__.py` re-exports the package's public names, so a split never changes an import elsewhere.

### 1.7 None

#### 1.7.1 Never assign None

Never assign `None`.

## 2. Tooling

### 2.1 Docstrings

#### 2.1.1 Docstring contents

Every function and method has an IDE-ready docstring: a summary line, then Args, Returns, and Raises.

#### 2.1.2 Private methods

Private methods included.

### 2.2 Static checks

Run these development checks from the inner `exemplar-audit-ubuntu/` folder after [setting up the skill environment](../SKILL.md#13-python-dependency). The tools run separately from the audit command.

```bash
uvx pyright@1.1.414 --pythonpath .venv/bin/python --pythonversion 3.12 scripts tests
uvx ruff@0.17.8 check --no-cache scripts tests
uvx ruff@0.17.8 format --check --no-cache scripts tests
```

Lint the full source and test directories. Use the last command to identify formatting differences. Apply the formatter only to Python files changed for the task and review that diff separately. Report remaining differences in untouched files. Reserve wider formatting changes for a separate pull request.
