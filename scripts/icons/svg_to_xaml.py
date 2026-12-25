"""Generates src/LogBouncer.App/Themes/Icons.xaml from Fluent UI System Icons.

Usage (Python 3.8+, no packages):
    python -I scripts/icons/svg_to_xaml.py <fluent-dir> [--fetch] [--out src/LogBouncer.App/Themes/Icons.xaml]

<fluent-dir> is a checkout of https://github.com/microsoft/fluentui-system-icons at FLUENT_COMMIT, or any folder
laid out like it (assets/<Group>/SVG/ic_fluent_<name>_<size>_regular.svg). With --fetch, the files icons.txt needs
and that are missing are first downloaded into <fluent-dir> from raw.githubusercontent.com at FLUENT_COMMIT (the
repository is large; only those files are fetched). The SVGs are read as data: nothing in them is run.

scripts/icons/icons.txt lists every icon the app uses as "Key = Group Name @ sizes", for example
"Settings = Settings @ 16 20". Each size becomes <Geometry x:Key="Icon<size>.Key">, the "Regular" style at that size.
Fluent draws each size separately for its pixel grid, so Controls/VectorIcon fills the geometry with the element's
foreground on that grid (its Grid property) and scales only when asked for another Size.

Every file is checked: a square viewBox of the named size, exactly one <path>, a plain fill (no gradient, no
transform), so a changed upstream file fails loudly instead of drawing wrongly. Path data is re-tokenised and written
with explicit commands and spaces.
"""

import argparse
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

FLUENT_COMMIT = "acc9fdaa5aa29883ff9acf9b5c944c18d2eb7331"  # 2026-12-14; packages 1.1.348
RAW = "https://raw.githubusercontent.com/microsoft/fluentui-system-icons/%s/" % FLUENT_COMMIT

SVG_NS = "{http://www.w3.org/2000/svg}"
NUMBER = re.compile(r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")
PARAMS = {"M": 2, "L": 2, "H": 1, "V": 1, "C": 6, "S": 4, "Q": 4, "T": 2, "A": 7, "Z": 0}


def fmt(v):
    """A number as WPF reads it: invariant, at most 4 decimals, no exponent."""
    s = ("%.4f" % v).rstrip("0").rstrip(".")
    return "0" if s in ("", "-0") else s


def tokenize(d):
    """SVG path data -> list of (command, [numbers]) with one command per segment."""
    out = []
    i, n = 0, len(d)
    cmd = None
    while i < n:
        c = d[i]
        if c.isspace() or c == ",":
            i += 1
            continue
        if c.isalpha():
            cmd = c
            i += 1
            if cmd.upper() == "Z":
                out.append((cmd, []))
            continue
        if cmd is None:
            raise ValueError("path data starts with a number: %r" % d[:20])
        count = PARAMS[cmd.upper()]
        args = []
        for k in range(count):
            while i < n and (d[i].isspace() or d[i] == ","):
                i += 1
            if cmd.upper() == "A" and k in (3, 4):
                # Arc flags are one character each and may touch the next number ("011 1").
                if i >= n or d[i] not in "01":
                    raise ValueError("bad arc flag in %r" % d)
                args.append(float(d[i]))
                i += 1
                continue
            m = NUMBER.match(d, i)
            if not m:
                raise ValueError("expected a number at %d in %r" % (i, d))
            args.append(float(m.group(0)))
            i = m.end()
        out.append((cmd, args))
        # Extra coordinate pairs after a moveto are linetos (SVG rule).
        if cmd == "M":
            cmd = "L"
        elif cmd == "m":
            cmd = "l"
    return out


def emit(segments):
    parts = []
    for cmd, args in segments:
        parts.append(cmd + (" " + " ".join(fmt(a) for a in args) if args else ""))
    return " ".join(parts)


def relative_path(group, size):
    name = group.lower().replace(" ", "_")
    return "assets/%s/SVG/ic_fluent_%s_%d_regular.svg" % (group, name, size)


def icon_data(path, size):
    root = ET.parse(path).getroot()
    if root.get("viewBox") != "0 0 %d %d" % (size, size):
        raise ValueError("%s: viewBox is %r, expected 0 0 %d %d" % (path, root.get("viewBox"), size, size))
    paths = []
    for el in root.iter():
        tag = el.tag.replace(SVG_NS, "")
        if tag == "svg":
            continue
        if tag != "path":
            raise ValueError("%s: unexpected <%s> (only one <path> is supported)" % (path, tag))
        if el.get("transform") or el.get("clip-path") or el.get("opacity"):
            raise ValueError("%s: transformed, clipped or translucent path" % path)
        if el.get("fill") not in ("#212121", "currentColor", None):
            raise ValueError("%s: unexpected fill %r" % (path, el.get("fill")))
        paths.append(el)
    if len(paths) != 1:
        raise ValueError("%s: %d paths, expected 1" % (path, len(paths)))
    rule = "F0" if paths[0].get("fill-rule") == "evenodd" else "F1"
    return rule + " " + emit(tokenize(paths[0].get("d")))


def fetch(root, rel):
    dest = os.path.join(root, *rel.split("/"))
    if os.path.exists(dest):
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    url = RAW + urllib.parse.quote(rel)
    with urllib.request.urlopen(url, timeout=60) as r:
        data = r.read()
    with open(dest, "wb") as f:
        f.write(data)
    print("fetched", rel)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("fluent")
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--out", default=os.path.join(here, "..", "..", "src", "LogBouncer.App", "Themes", "Icons.xaml"))
    args = ap.parse_args()

    entries = []
    with open(os.path.join(here, "icons.txt"), encoding="utf-8") as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            key, rest = [s.strip() for s in line.split("=", 1)]
            group, sizes = [s.strip() for s in rest.split("@", 1)]
            for size in [int(s) for s in sizes.split()]:
                rel = relative_path(group, size)
                if args.fetch:
                    fetch(args.fluent, rel)
                path = os.path.join(args.fluent, *rel.split("/"))
                if not os.path.exists(path):
                    sys.exit("Missing %s (key %s); run with --fetch" % (rel, key))
                entries.append(("Icon%d.%s" % (size, key), "Fluent %s, %d regular" % (group, size), icon_data(path, size)))

    keys = [k for k, _, _ in entries]
    dupes = {k for k in keys if keys.count(k) > 1}
    if dupes:
        sys.exit("Duplicate keys: %s" % ", ".join(sorted(dupes)))

    out = [
        "<!--",
        "    GENERATED FILE: do not edit by hand. Regenerate with",
        "        python -I scripts/icons/svg_to_xaml.py <fluent checkout or cache folder>",
        "    (with the fetch option to download missing files) after changing scripts/icons/icons.txt.",
        "",
        "    Icons: Fluent UI System Icons (https://github.com/microsoft/fluentui-system-icons, MIT, Copyright (c) 2020",
        "    Microsoft Corporation) at commit %s. Notices in THIRD-PARTY-NOTICES.txt." % FLUENT_COMMIT[:7],
        "    Icon<size>.Key is the Regular style drawn for a <size> px grid: Controls/VectorIcon fills it with the",
        "    element's foreground, with Grid set to that size.",
        "-->",
        '<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"',
        '                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"',
        '                    xmlns:po="http://schemas.microsoft.com/winfx/2006/xaml/presentation/options"',
        '                    xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"',
        '                    mc:Ignorable="po">',
    ]
    for key, note, data in sorted(entries):
        out.append("    <!-- %s -->" % note)
        out.append('    <Geometry x:Key="%s" po:Freeze="True">%s</Geometry>' % (key, data))
    out.append("</ResourceDictionary>")
    if any("--" in line for line in out[1:9]):
        sys.exit("The header comment must not contain '--' (XML comments can't).")
    with open(args.out, "w", encoding="utf-8", newline="\r\n") as f:
        f.write("\n".join(out) + "\n")
    print("Wrote %d geometries to %s" % (len(entries), os.path.normpath(args.out)))


if __name__ == "__main__":
    main()
