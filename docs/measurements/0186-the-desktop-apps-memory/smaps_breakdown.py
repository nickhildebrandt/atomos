#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Breaks one process's /proc/<pid>/smaps down by what each mapping is.

    smaps_breakdown.py <smaps file> [top N]

Prints the PSS (KiB) per category, then the N largest mappings by PSS.
"""
import re
import sys
from collections import defaultdict

RULES = [
    ("mesa (libgallium/dri)", re.compile(r"libgallium|/dri/|libGLX_mesa|libEGL_mesa|libglapi|libgbm")),
    ("llvm", re.compile(r"libLLVM")),
    ("vulkan", re.compile(r"libvulkan")),
    ("gl dispatch (glvnd)", re.compile(r"libEGL\.so|libGL\.so|libGLESv2|libGLdispatch|libOpenGL")),
    ("gtk4", re.compile(r"libgtk-4")),
    ("libadwaita", re.compile(r"libadwaita")),
    ("gtksourceview", re.compile(r"libgtksourceview")),
    ("glib/gobject/gio", re.compile(r"libglib-2|libgobject-2|libgio-2|libgmodule|libgirepository")),
    ("pango/harfbuzz/freetype/fontconfig", re.compile(r"libpango|libharfbuzz|libfreetype|libfontconfig|libfribidi|libgraphite|libthai|libdatrie")),
    ("cairo/pixman/png/jpeg/tiff", re.compile(r"libcairo|libpixman|libpng|libjpeg|libtiff|libwebp|librsvg|libgdk_pixbuf")),
    ("gstreamer/pulse/pipewire", re.compile(r"libgst|gstreamer|libpulse|libpipewire|libspa|/spa-")),
    ("font files", re.compile(r"\.(ttf|otf|ttc|pfb|woff2?)$")),
    ("fontconfig cache", re.compile(r"fontconfig/.*cache")),
    ("icon/mime/gresource caches", re.compile(r"icon-theme\.cache|/mime/|\.gresource|gschemas\.compiled")),
    ("locale/gconv", re.compile(r"locale|gconv")),
    ("libc/ld/libstdc++/libm/libgcc", re.compile(r"libc\.so|ld-linux|libstdc\+\+|libm\.so|libgcc_s|libz\.so|libzstd|liblzma|libbz2|libffi|libpcre|libmount|libblkid|libselinux|libsystemd|libcap|libdrm|libwayland|libxkbcommon|libepoxy|libX|libxcb|libexpat|libxml2|libsqlite|libmpfr|libmpc|libgmp|libuuid|libdbus|libcrypt|libssl|libgnutls|libnettle|libhogweed|libtasn1|libidn|libunistring|libp11|libgcrypt|libgpg|libelf|libsensors|libLerc|libdeflate|libjbig|libsharpyuv|libappstream|libtinysparql|libicu|libcloudproviders|libcolord|liblcms|libcups|libavahi|libkrb|libk5crypto|libcom_err|libkeyutils|libgssapi|libresolv|libbrotli|libsoup|libpsl|libnghttp|libxmlb|libyaml|libstemmer|libcurl|libarchive|libacl|libattr|liblz4|libb2|libmd")),
    ("memfd (shm buffers)", re.compile(r"^/memfd:|memfd:")),
    ("/dev/dri", re.compile(r"^/dev/dri")),
    ("/dev/shm or tmpfs", re.compile(r"^/dev/shm|^/run/|^/tmp/")),
    ("[heap]", re.compile(r"^\[heap\]$")),
    ("[stack]", re.compile(r"^\[stack")),
    ("vdso/vvar", re.compile(r"^\[v")),
]


def category(path, program):
    if path == "":
        return "anonymous"
    if program and path.endswith(program):
        return "the program's binary"
    for name, pattern in RULES:
        if pattern.search(path):
            return name
    if path.startswith("/usr/lib") or path.startswith("/lib"):
        return "other shared libraries"
    return "other files"


def main():
    source = sys.argv[1]
    top = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    program = sys.argv[3] if len(sys.argv) > 3 else ""
    header = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)$")
    mappings = []
    current = None
    with open(source) as smaps:
        for line in smaps:
            match = header.match(line)
            if match:
                start, end = int(match.group(1), 16), int(match.group(2), 16)
                current = {"size": (end - start) // 1024, "perms": match.group(3),
                           "path": match.group(4).strip(), "Pss": 0, "Rss": 0,
                           "Private_Dirty": 0, "Swap": 0, "Anonymous": 0}
                mappings.append(current)
                continue
            key, _, value = line.partition(":")
            if current is not None and key in current and key not in ("size", "perms", "path"):
                current[key] = int(value.split()[0])
    sums = defaultdict(lambda: [0, 0, 0])
    for mapping in mappings:
        name = category(mapping["path"], program)
        sums[name][0] += mapping["Pss"]
        sums[name][1] += mapping["Rss"]
        sums[name][2] += mapping["Private_Dirty"]
    total = sum(value[0] for value in sums.values())
    print(f"PSS total {total} KiB ({total / 1024:.1f} MiB), {len(mappings)} mappings")
    print(f"{'category':40} {'PSS KiB':>9} {'RSS KiB':>9} {'PrivDirty':>9}")
    for name, (pss, rss, dirty) in sorted(sums.items(), key=lambda item: -item[1][0]):
        print(f"{name:40} {pss:9} {rss:9} {dirty:9}")
    anon = [m for m in mappings if m["path"] == ""]
    big = [m for m in anon if m["size"] >= 60 * 1024]
    print(f"anonymous mappings: {len(anon)}; of them >= 60 MiB reserved (malloc arenas, thread stacks' areas): {len(big)}, PSS {sum(m['Pss'] for m in big)} KiB")
    stacks = [m for m in anon if 8000 <= m["size"] <= 8200]
    print(f"anonymous ~8 MiB mappings (thread stacks): {len(stacks)}, PSS {sum(m['Pss'] for m in stacks)} KiB")
    print(f"top {top} mappings by PSS:")
    for mapping in sorted(mappings, key=lambda m: -m["Pss"])[:top]:
        print(f"  {mapping['Pss']:8} KiB pss {mapping['size']:9} KiB size {mapping['perms']} {mapping['path'] or '(anonymous)'}")


main()
