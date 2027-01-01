"""Draw the study's figures from its result files.

    python study/figures.py

Writes study/figures/coverage.svg from study/results/coverage.csv. It uses no
plotting library: the figure is a grid, and a grid is easy to write as SVG.
"""

from __future__ import annotations

import csv
from html import escape
from pathlib import Path

HERE = Path(__file__).parent
FONT = "'Segoe UI', Helvetica, Arial, sans-serif"
INK, QUIET, EMPTY = "#191919", "#666666", "#efefef"

# One hue, light to dark: the darker the cell, the more firmly the call is denied.
# verdict -> (fill, letter, letter colour, legend text)
LEVELS = {
    "YES": ("#0f4a96", "Y", "#ffffff", "Yes: denies the call outright"),
    "COND": ("#338ced", "C", "#ffffff", "Conditional: denies it when a condition holds"),
    "SCOPED": ("#84b9f3", "S", INK, "Scoped: denies it for named resources only"),
}

CELL_W, CELL_H, GAP = 40, 24, 2
LEFT, TOP = 372, 150


def _name(folder: str) -> str:
    """owner_repo, as the corpus folders are called, back to owner/repo."""
    return folder.replace("_", "/", 1)


def coverage_svg(rows: list[dict[str, str]]) -> str:
    scenarios = [c for c in rows[0] if c not in ("collection", "deny_statements", "files")]

    def covered(row: dict[str, str]) -> int:
        return sum(row[s] in LEVELS for s in scenarios)

    rows = sorted(rows, key=lambda r: (-covered(r), r["collection"].lower()))
    step_x, step_y = CELL_W + GAP, CELL_H + GAP
    grid_w, grid_h = len(scenarios) * step_x, len(rows) * step_y
    width, height = LEFT + grid_w + 70, TOP + grid_h + 112
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-labelledby="t d" '
        f'font-family="{FONT}">',
        '<title id="t">Which public policy collections aim at each of the 12 scenarios</title>',
        f'<desc id="d">A grid of {len(rows)} collections by {len(scenarios)} scenarios. '
        "The same data is in study/results/coverage.csv.</desc>",
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
    ]

    for i, scenario in enumerate(scenarios):
        x = LEFT + i * step_x + CELL_W / 2
        out.append(
            f'<text x="{x}" y="{TOP - 10}" font-size="12" fill="{INK}" '
            f'transform="rotate(-45 {x} {TOP - 10})">{escape(scenario)}</text>'
        )
    out.append(
        f'<text x="{LEFT + grid_w + 14}" y="{TOP - 10}" font-size="11.5" fill="{QUIET}">'
        f"of {len(scenarios)}</text>"
    )

    for j, row in enumerate(rows):
        y = TOP + j * step_y
        out.append(
            f'<text x="{LEFT - 10}" y="{y + 16}" font-size="12" fill="{INK}" '
            f'text-anchor="end">{escape(_name(row["collection"]))}</text>'
        )
        for i, scenario in enumerate(scenarios):
            x = LEFT + i * step_x
            fill, letter, colour, meaning = LEVELS.get(
                row[scenario], (EMPTY, "", INK, "Not covered")
            )
            out.append(
                f'<rect x="{x}" y="{y}" width="{CELL_W}" height="{CELL_H}" rx="3" fill="{fill}">'
                f"<title>{escape(_name(row['collection']))}, {escape(scenario)}: "
                f"{escape(meaning.split(':')[0])}</title></rect>"
            )
            if letter:
                out.append(
                    f'<text x="{x + CELL_W / 2}" y="{y + 16}" font-size="11.5" font-weight="600" '
                    f'fill="{colour}" text-anchor="middle" pointer-events="none">{letter}</text>'
                )
        out.append(
            f'<text x="{LEFT + grid_w + 14}" y="{y + 16}" font-size="12" fill="{INK}">'
            f"{covered(row)}</text>"
        )

    foot = TOP + grid_h + 18
    out.append(
        f'<text x="{LEFT - 10}" y="{foot}" font-size="11.5" fill="{QUIET}" text-anchor="end">'
        f"collections with any rule aimed at it, of {len(rows)}</text>"
    )
    for i, scenario in enumerate(scenarios):
        count = sum(row[scenario] in LEVELS for row in rows)
        out.append(
            f'<text x="{LEFT + i * step_x + CELL_W / 2}" y="{foot}" font-size="12" fill="{INK}" '
            f'text-anchor="middle">{count}</text>'
        )

    legend = foot + 30
    entries = [*LEVELS.values(), (EMPTY, "", INK, "Not covered: no rule aimed at this call")]
    for k, (fill, letter, colour, meaning) in enumerate(entries):
        x, y = 24 + (k % 2) * 440, legend + (k // 2) * 28
        out.append(
            f'<rect x="{x}" y="{y}" width="{CELL_W}" height="{CELL_H - 4}" rx="3" fill="{fill}"/>'
        )
        if letter:
            out.append(
                f'<text x="{x + CELL_W / 2}" y="{y + 14.5}" font-size="11.5" font-weight="600" '
                f'fill="{colour}" text-anchor="middle">{letter}</text>'
            )
        out.append(
            f'<text x="{x + CELL_W + 8}" y="{y + 14.5}" font-size="12" fill="{INK}">'
            f"{escape(meaning)}</text>"
        )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main() -> None:
    with (HERE / "results" / "coverage.csv").open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    target = HERE / "figures" / "coverage.svg"
    target.parent.mkdir(exist_ok=True)
    target.write_text(coverage_svg(rows), encoding="utf-8", newline="\n")
    print(f"{target.relative_to(HERE.parent)}: {len(rows)} collections")


if __name__ == "__main__":
    main()
