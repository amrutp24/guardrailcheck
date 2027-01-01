"""The tool's name.

Do not edit this by hand: `python scripts/rename.py <new-name>` changes the
name here, in the package folder, pyproject, the Terraform and the docs.
"""

NAME = "guardrailcheck"

# Every resource the tool creates starts with this. Cleanup refuses to delete
# anything that doesn't.
CANARY_PREFIX = f"{NAME}-canary-"

# Every resource that can carry a tag gets this one, set to the run's id.
CANARY_TAG = f"{NAME}-canary-run"

CONFIG_FILE = f"{NAME}.yaml"
STATE_DIR = f".{NAME}"
