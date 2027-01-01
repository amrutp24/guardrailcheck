# Maintaining guardrailcheck

Notes for whoever maintains the project or a fork of it. Nothing here is needed to use the tool.

## Changing the name

`python scripts/rename.py <new-name>` changes it everywhere. Do it before you build the sandbox:
the name is in every role, policy and canary, so a sandbox built under one name has to be rebuilt
to be used under another. The script leaves a built sandbox's own records alone (Terraform state
and variables, your settings file, past reports).

## Publishing to PyPI

The project is not on PyPI. `pyproject.toml` carries the classifier `Private :: Do Not Upload`,
which makes PyPI reject an upload, so that nobody publishes it there by mistake. Remove that line
before a deliberate upload.

## Redrawing the figures

- `python scripts/architecture.py <unpacked icon package folder>` redraws `docs/architecture.svg`
  from AWS's [Architecture Icons](https://aws.amazon.com/architecture/icons/) package, which is
  not kept in this repository.
- `python study/figures.py` redraws `study/figures/coverage.svg` from `study/results/`.
