"""Give the tool its real name: python scripts/rename.py <new-name>

Changes the name everywhere at once: package folder, settings, Terraform,
action, docs and tests. Check first that the name is free on PyPI and GitHub.
Rename before the sandbox is built, or the Terraform will want to replace it.
"""

import re
import sys
from pathlib import Path

SKIP = {".git", ".venv", "__pycache__", ".terraform", ".pytest_cache", ".ruff_cache", "dist"}


def rename(root: Path, new: str) -> int:
    branding = next(root.glob("src/*/branding.py"))
    old = re.search(r'^NAME = "(\w+)"', branding.read_text(), re.M).group(1)
    if not re.fullmatch(r"[a-z][a-z0-9]{2,19}", new):
        raise SystemExit("Use 3 to 20 lowercase letters and digits, starting with a letter.")
    if new == old:
        raise SystemExit(f"It is already called {old}.")

    paths = [p for p in root.rglob("*") if not SKIP & set(p.relative_to(root).parts)]
    paths = [p for p in paths if not any(part.endswith(".egg-info") for part in p.parts)]
    changed = 0
    for path in (p for p in paths if p.is_file()):
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        if old in text:
            path.write_text(text.replace(old, new))
            changed += 1
    # Deepest first, so a folder is renamed after what is inside it.
    for path in sorted(paths, key=lambda p: len(p.parts), reverse=True):
        if old in path.name:
            path.rename(path.with_name(path.name.replace(old, new)))
    return changed


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    count = rename(Path(__file__).resolve().parents[1], sys.argv[1])
    print(f"Renamed in {count} files. Now run: pip install -e '.[dev]' && pytest")
