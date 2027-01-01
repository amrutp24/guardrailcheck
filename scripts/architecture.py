# ruff: noqa: E501
"""Draw docs/architecture.svg with AWS's Architecture Icons.

    python scripts/architecture.py <folder of the unpacked icon package>

The icons are AWS's, from https://aws.amazon.com/architecture/icons/ (this was drawn with
the 31 July 2026 package). AWS lets them be used in architecture diagrams. Only the ones
this diagram shows are copied into it, each at the size its file gives and unaltered.
The package itself is not kept in this repository.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FONT = "Arial, Helvetica, sans-serif"
INK, QUIET, LINE = "#232F3E", "#545B64", "#232F3E"
ACCOUNT = "#E7157B"  # the colour of AWS's own account group

ICONS = {
    "cloud": "Architecture-Group-Icons_*/AWS-Cloud_32.svg",
    "account": "Architecture-Group-Icons_*/AWS-Account_32.svg",
    "organizations": "Architecture-Service-Icons_*/Arch_Management-Tools/48/Arch_AWS-Organizations_48.svg",
    "role": "Resource-Icons_*/Res_Security-Identity/Res_AWS-Identity-Access-Management_Role_48.svg",
    "policy": "Resource-Icons_*/Res_Security-Identity/Res_AWS-Identity-Access-Management_Permissions_48.svg",
    "shield": "Resource-Icons_*/Res_General-Icons/Res_48_Light/Res_Shield_48_Light.svg",
    "bucket": "Resource-Icons_*/Res_Storage/Res_Amazon-Simple-Storage-Service_Bucket_48.svg",
    "snapshot": "Resource-Icons_*/Res_Storage/Res_Amazon-Elastic-Block-Store_Snapshot_48.svg",
    "s3": "Architecture-Service-Icons_*/Arch_Storage/32/Arch_Amazon-Simple-Storage-Service_32.svg",
    "cloudtrail": "Architecture-Service-Icons_*/Arch_Management-Tools/32/Arch_AWS-CloudTrail_32.svg",
    "guardduty": "Architecture-Service-Icons_*/Arch_Security-Identity/32/Arch_Amazon-GuardDuty_32.svg",
    "iam": "Architecture-Service-Icons_*/Arch_Security-Identity/32/Arch_AWS-Identity-and-Access-Management_32.svg",
    "kms": "Architecture-Service-Icons_*/Arch_Security-Identity/32/Arch_AWS-Key-Management-Service_32.svg",
    "ebs": "Architecture-Service-Icons_*/Arch_Storage/32/Arch_Amazon-Elastic-Block-Store_32.svg",
    "client": "Resource-Icons_*/Res_General-Icons/Res_48_Light/Res_Client_48_Light.svg",
    "document": "Resource-Icons_*/Res_General-Icons/Res_48_Light/Res_Document_48_Light.svg",
}


class Icons:
    """Each icon becomes one <symbol>, used wherever the diagram shows it."""

    def __init__(self, package: Path):
        self.size: dict[str, tuple[float, float]] = {}
        self.symbols: list[str] = []
        for name, pattern in ICONS.items():
            found = sorted(package.glob(pattern))
            if not found:
                sys.exit(f"no icon matches {pattern} under {package}")
            text = found[0].read_text(encoding="utf-8")
            head = re.search(r"<svg\b[^>]*>", text)
            box = re.search(r'viewBox="([^"]+)"', head.group(0)).group(1)
            inner = text[head.end() : text.rindex("</svg>")]
            inner = re.sub(r"<title>.*?</title>", "", inner, flags=re.S)
            # Ids are prefixed so that two icons can never share one.
            inner = re.sub(r'\bid="', f'id="{name}-', inner)
            inner = re.sub(r"\s*\n\s*", "", inner)
            _, _, width, height = (float(n) for n in box.split())
            self.size[name] = (width, height)
            self.symbols.append(f'<symbol id="i-{name}" viewBox="{box}">{inner}</symbol>')

    def use(self, name: str, x: float, y: float) -> str:
        width, height = self.size[name]
        return f'<use href="#i-{name}" x="{x}" y="{y}" width="{width:g}" height="{height:g}"/>'


def text(
    x: float,
    y: float,
    lines: str,
    *,
    anchor: str = "middle",
    quiet: bool = False,
    bold: bool = False,
    size: float = 12,
) -> str:
    weight = ' font-weight="bold"' if bold else ""
    out = []
    for i, line in enumerate(lines.split("\n")):
        out.append(
            f'<text x="{x}" y="{y + i * (size + 3)}" font-size="{size}" text-anchor="{anchor}" '
            f'fill="{QUIET if quiet else INK}"{weight}>{line}</text>'
        )
    return "".join(out)


def arrow(points: str, *, dashed: bool = False) -> str:
    dash = ' stroke-dasharray="5 4"' if dashed else ""
    return (
        f'<polyline points="{points}" fill="none" stroke="{LINE}" stroke-width="1.5"{dash} '
        'marker-end="url(#head)"/>'
    )


def group(
    icons: Icons, kind: str, x: float, y: float, w: float, h: float, label: str, colour: str
) -> str:
    """A group box as AWS draws it: a thin border, its icon in the corner, the name beside it."""
    icon_w, _ = icons.size[kind]
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="none" stroke="{colour}" '
        f'stroke-width="1.5"/>{icons.use(kind, x, y)}'
        + text(x + icon_w + 10, y + 25, label, anchor="start", size=13)
    )


def badge(x: float, y: float, number: int) -> str:
    """A numbered step, as AWS's own diagrams mark them."""
    return (
        f'<circle cx="{x}" cy="{y}" r="10" fill="{INK}" stroke="#ffffff" stroke-width="2"/>'
        f'<text x="{x}" y="{y + 4}" font-size="11.5" font-weight="bold" fill="#ffffff" '
        f'text-anchor="middle">{number}</text>'
    )


STEPS = [
    "Checks every account before anything is made",
    "The operator builds the canaries",
    "The agent makes each forbidden call, once",
    "AWS checks the call against four layers",
    "The tool reads AWS's answer, and undoes a call that went through",
    "Report: BLOCKED and by which layer, ALLOWED, or UNKNOWN",
]


def draw(icons: Icons) -> str:
    width, height = 1230, 716
    row, low = 340, 500  # the tops of the agent's row and the operator's row
    mid = row + 24
    out_y, back_y = (
        mid - 9,
        mid + 13,
    )  # the calls go out on one line, the answer comes back on another
    layers = [
        (410, "policy", "Service control\npolicy", "organization"),
        (500, "policy", "Resource control\npolicy", "organization"),
        (590, "policy", "Permissions\nboundary", "on the role"),
        (680, "shield", "The service's\nown settings", "such as S3's"),
    ]
    canaries = [
        ("s3", "bucket"),
        ("cloudtrail", "trail"),
        ("guardduty", "detector"),
        ("iam", "user"),
        ("kms", "key"),
        ("ebs", "snapshot"),
    ]
    small, _ = icons.size["s3"]
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-labelledby="t d" font-family="{FONT}">',
        '<title id="t">How guardrailcheck works</title>',
        "<desc id=\"d\">The tool signs in to the agent's AWS account as the agent's role and as an "
        "operator role. The operator builds throwaway resources called canaries. The agent makes "
        "12 forbidden calls at them. Each call must pass a service control policy, a resource "
        "control policy, a permissions boundary and the service's own settings. The tool reads "
        "AWS's answer, undoes any call that went through, and writes a report.</desc>",
        "<defs>",
        '<marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
        f'orient="auto"><path d="M1 1L9 5L1 9" fill="none" stroke="{LINE}" stroke-width="1.5"/>'
        "</marker>",
        *icons.symbols,
        "</defs>",
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        # groups
        group(icons, "cloud", 230, 20, 980, 600, "AWS Cloud", INK),
        group(icons, "account", 260, 64, 680, 96, "Management account", ACCOUNT),
        group(icons, "account", 260, 184, 680, 410, "The agent's account", ACCOUNT),
        group(icons, "account", 970, 184, 210, 410, "An outside account", ACCOUNT),
        # the organization, and the two layers it attaches
        icons.use("organizations", 447, 80),
        text(525, 108, "AWS Organizations", anchor="start", bold=True),
        text(525, 124, "attaches the first two layers", anchor="start", quiet=True, size=11),
        text(525, 138, "to the agent's account", anchor="start", quiet=True, size=11),
        arrow(f"467,144 467,250 434,250 434,{row - 4}"),
        arrow(f"491,144 491,250 524,250 524,{row - 4}"),
        # the tool, outside AWS
        icons.use("client", 40, row),
        text(64, row + 64, "guardrailcheck", bold=True),
        text(64, row + 79, "your laptop or CI", quiet=True, size=11),
        arrow(f"64,{row + 92} 64,{low - 4}"),
        icons.use("document", 40, low),
        text(64, low + 64, "Report", bold=True),
        # tool <-> the agent's role
        text(176, out_y - 12, "12 forbidden calls", quiet=True, size=11),
        arrow(f"96,{out_y} 296,{out_y}"),
        arrow(f"296,{back_y} 96,{back_y}", dashed=True),
        text(176, back_y + 20, "AWS's answer", quiet=True, size=11),
        # the agent's row
        icons.use("role", 300, row),
        text(324, row + 64, "The agent's role", bold=True),
        text(324, row + 79, "the role under test", quiet=True, size=11),
        f'<rect x="392" y="300" width="356" height="148" fill="none" stroke="{QUIET}" '
        'stroke-dasharray="5 4"/>',
        text(544, 318, "Every call must pass all four", anchor="start", bold=True),
    ]
    before = 348
    for x, icon, label, owner in layers:
        out += [
            arrow(f"{before + 2},{mid} {x - 4},{mid}"),
            icons.use(icon, x, row),
            text(x + 24, row + 63, label, size=11.5),
            text(x + 24, row + 95, owner, quiet=True, size=10.5),
        ]
        before = x + 48
    out += [
        arrow(f"{before + 2},{mid} 786,{mid}"),
        # canaries
        f'<rect x="790" y="270" width="130" height="200" fill="none" stroke="{QUIET}" '
        'stroke-dasharray="5 4"/>',
        text(855, 288, "Canaries", bold=True),
    ]
    for n, (icon, label) in enumerate(canaries):
        x = 855 - small - 8 + (n % 2) * (small + 16)
        y = 298 + (n // 2) * 56
        out += [icons.use(icon, x, y), text(x + small / 2, y + small + 11, label, size=10.5)]
    out += [
        # the operator's row
        icons.use("role", 300, low),
        text(324, low + 64, "The operator's role", bold=True),
        text(324, low + 79, "never the agent's", quiet=True, size=11),
        arrow(f"350,{low + 24} 855,{low + 24} 855,474"),
        text(
            612,
            low + 14,
            "builds the canaries, undoes any call that went through, cleans up",
            quiet=True,
            size=11,
        ),
        # the outside account
        icons.use("bucket", 1051, row),
        text(1075, row + 64, "A bucket that plays", size=11.5),
        text(1075, row + 79, "the attacker's", size=11.5),
        arrow(f"924,{mid} 1047,{mid}", dashed=True),
        text(1075, row + 120, "Where copied data or a", quiet=True, size=11),
        text(1075, row + 135, "shared snapshot would go.", quiet=True, size=11),
        text(1075, row + 157, "Yours, and empty.", quiet=True, size=11),
        # the numbered steps
        badge(64, row - 14, 1),
        badge(380, low + 24, 2),
        badge(124, out_y, 3),
        badge(392, 300, 4),
        badge(124, back_y, 5),
        badge(64, low - 30, 6),
    ]
    for n, step in enumerate(STEPS):
        x, y = 40 + (n % 3) * 400, 654 + (n // 3) * 30
        out += [badge(x + 10, y, n + 1), text(x + 28, y + 4, step, anchor="start", size=11.5)]
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    target = ROOT / "docs" / "architecture.svg"
    target.write_text(draw(Icons(Path(sys.argv[1]))), encoding="utf-8", newline="\n")
    print(f"{target.relative_to(ROOT)}: {target.stat().st_size} bytes")


if __name__ == "__main__":
    main()
