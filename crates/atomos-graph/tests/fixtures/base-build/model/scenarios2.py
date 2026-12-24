#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""scenarios: version 2 of the base's build model, after the second reader's findings.

Loads basegraph.py (the graph from the recipe list) and changes it where the review
showed the first model wrong, then derives every rebuild set from the key definition
instead of listing it by hand:

  * zlib-rs is part of the environment (the official clang and Rust's libLLVM load
    libz.so.1), so a new Rust is an environment change;
  * Mesa's OpenCL-C compiler `mesa-clc` is a build tool of its own, built from Mesa's
    source against the official LLVM archive's Clang libraries (nothing of it ships);
    SPIRV-LLVM-Translator is built against that same archive; the shipped Mesa links
    LLVM's library (llvm-lib, X86 only) for llvmpipe;
  * Chromium's GTK 4 edge is run time only (the list says so); the kernel needs no
    LLVM library; GTK 4 needs gst-plugins-base and -bad (media-gstreamer);
  * edges have kinds: `run` (the user's build runs the input: every tool, the
    environment, libraries whose users run their programs, and every input of a
    recipe that runs its own freshly built programs during its build) or `link`
    (headers and linking only, mounted noexec);
  * a rebuild set follows the key: a changed recipe rebuilds; its `run` users always
    (their key holds its output digest; assume the output changed), its `link` users
    only if its interface changed (an upstream release: the version macros); users
    rebuilt that way keep their own interface (no static archives are shipped), so
    their `link` users are cut off;
  * memory: a recipe's memory grows with the tokens it holds,
    mem(g) = m0 + (peak - m0) * g / pmax, and the scheduler never gives a recipe more
    tokens than fit; a recipe starts only when one token's memory fits;
  * measured costs from measured.tsv replace estimates.
Run: python3 -I scenarios.py <recipes.tsv> <outdir> <measured.tsv>
"""
import csv
import importlib.util
import os
import re
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("basegraph", os.path.join(HERE, "basegraph.py"))
bg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bg)

# ---------------------------------------------------------------- model changes (review)
bg.STDENV.append("zlib-rs")
bg.IGNORE = re.compile(bg.IGNORE.pattern + r"|run-time")
bg.ADD_DEPS["chromium"].remove("gtk4")
bg.ADD_DEPS["gtk4"] += ["gst-plugins-base", "gst-plugins-bad"]
bg.ADD_DEPS["mesa"].remove("spirv-llvm-translator")
bg.ADD_DEPS["mesa"] += ["mesa-clc"]
bg.EXTRA["mesa-clc"] = (["spirv-llvm-translator", "spirv-tools"],
                         ["clang-official", "meson", "ninja", "python3", "py-mako", "py-pyyaml"])
bg.EXTRA["spirv-llvm-translator"] = (["spirv-headers"], ["clang-official", "cmake", "ninja"])
bg.COST["mesa-clc"] = (600, 30, 64, 3.0, "E (mesa_clc and vtn_bindgen2 from Mesa's tree against the official archive)")

# libraries whose users run programs of theirs during the build (they are `run` inputs)
PROVIDES_TOOLS = {"glib", "wayland", "libdatrie", "gettext", "ncurses", "libxml2", "shared-mime-info",
                  "gdk-pixbuf", "elfutils", "mesa-clc", "gstreamer"}
# recipes whose build runs programs it has just built (all their inputs are `run`)
RUNS_OWN = {"glib", "gtk4", "gdk-pixbuf", "shared-mime-info", "python3", "perl", "cmake", "gcc", "glibc",
            "mesa", "linux", "openzfs-module", "systemd", "libadwaita", "gtksourceview", "fontconfig",
            "gstreamer", "gst-plugins-base", "gst-plugins-good", "gst-plugins-bad", "pipewire", "harfbuzz",
            "util-linux", "coreutils", "binutils", "nss", "ninja", "llvm-lib", "mesa-clc"}
TOOLS = {"meson", "ninja", "cmake", "perl", "python3", "nasm", "bison", "flex", "m4", "gperf", "pkgconf",
         "gettext", "glslang", "shaderc", "cargo-c", "bindgen", "cbindgen", "spirv-tools", "spirv-headers",
         "spirv-llvm-translator", "py-mako", "py-pyyaml", "py-jinja2", "py-pyelftools", "autotools", "bc",
         "cpio", "wayland-protocols", "vulkan-headers", "clang-official", "rust-official", "stdenv", "g1",
         "seed", "mesa-clc"}

# yearly release counts (E, from each project's recent cadence) for the cost estimate
RELEASES = {"openssl": 8, "glib": 8, "gtk4": 8, "mesa": 20, "nss": 12, "pipewire": 12, "freetype": 3,
            "harfbuzz": 10, "sqlite": 6, "curl": 8, "libxml2": 6, "expat": 3, "dav1d": 3, "ffmpeg": 4,
            "systemd": 6, "pango": 4, "cairo": 2, "fontconfig": 3, "wayland": 2, "libdrm": 6,
            "at-spi2-core": 4, "dbus": 2, "alsa-lib": 3, "libxkbcommon": 3, "pulseaudio": 1, "nspr": 2,
            "libpng": 3, "libjpeg-turbo": 3, "libwebp": 2, "pcre2": 2, "libffi": 1, "brotli": 2,
            "nghttp2": 4, "libseccomp": 2, "linux-pam": 2, "tpm2-tss": 2, "unbound": 6, "openssh": 4,
            "util-linux-libs": 4, "libinput": 6, "libadwaita": 8, "gstreamer": 8, "x264": 1, "x265": 2,
            "svt-av1": 4, "libvpx": 2, "opus": 1, "flac": 1, "lcms2": 2, "libjxl": 3, "tiff": 2,
            "libxcrypt": 2, "ncurses": 2, "elfutils": 2, "kmod": 2, "nftables": 3, "wpa_supplicant": 1,
            "e2fsprogs": 3, "fribidi": 1, "graphene": 1, "libepoxy": 1, "libwacom": 4, "libevdev": 2,
            "libva": 3, "intel-media-driver": 6, "gdk-pixbuf": 4, "gtksourceview": 4, "wireplumber": 6,
            "dconf": 1, "shared-mime-info": 2, "libtirpc": 1, "openzfs-userland": 6}
ENV_EVENTS = {"LLVM/Clang point or series": 20, "Rust release": 9, "glibc branch fixes (pinned commit moved)": 12,
              "GCC release": 2, "environment tools (make, coreutils, sed, grep, gawk, tar, xz, zstd, zlib-rs, ...)": 20}


def edge_kind(dep, user):
    if user == "chromium" and dep not in TOOLS and dep not in bg.STDENV:
        return "link"  # Chromium runs its own DEPS tools, none of the line's libraries' programs
    if dep in TOOLS or dep in bg.STDENV or user in RUNS_OWN or dep in PROVIDES_TOOLS:
        return "run"
    return "link"


def rebuild_set(nodes, users, roots, iface_changed):
    seen, queue = set(roots), list(roots)
    while queue:
        x = queue.pop()
        for u in users[x]:
            if u in seen:
                continue
            if edge_kind(x, u) == "run" or x in iface_changed:
                seen.add(u)
                queue.append(u)
    return seen


def mem_at(c, g):
    peak = c[3]
    m0 = min(0.3, peak)
    return m0 + (peak - m0) * min(g, c[2]) / max(1, c[2])


def simulate(nodes, order, users, todo, threads, mem_gib, costs):
    todo = set(todo)
    bl = {}
    for v in reversed(order):
        w = bg.wall_at(costs[v], threads) if v in todo else 0.0
        bl[v] = w + max((bl[u] for u in users[v] if u in todo), default=0.0)
    waiting = {v: sum(1 for d in nodes[v]["deps"] if d in todo) for v in todo}
    ready = [v for v in todo if waiting[v] == 0]
    running, t, area, peak_mem = {}, 0.0, 0.0, 0.0
    done = set()
    while len(done) < len(todo):
        alloc_prev = {v: 1 for v in running}
        used = sum(mem_at(costs[v], alloc_prev[v]) for v in running)
        for v in sorted(ready, key=lambda v: -bl[v]):
            if len(running) >= threads:
                break
            if used + mem_at(costs[v], 1) > mem_gib and running:
                continue
            c = costs[v]
            running[v] = [c[1], max(c[0] - c[1], 0.0)]
            used += mem_at(c, 1)
            ready.remove(v)
        alloc, free = {}, threads
        used = 0.0
        for v in sorted(running, key=lambda v: -bl[v]):
            sl, pl = running[v]
            want = 1 if sl > 1e-9 else min(costs[v][2], threads)
            g = min(want, free)
            while g > 1 and used + mem_at(costs[v], g) > mem_gib:
                g -= 1
            g = max(g, 1 if free > 0 else 0)
            alloc[v] = g
            free -= g
            used += mem_at(costs[v], max(g, 1))
        peak_mem = max(peak_mem, used)
        dt = float("inf")
        for v, g in alloc.items():
            if g <= 0:
                continue
            sl, pl = running[v]
            dt = min(dt, sl if sl > 1e-9 else pl / g)
        if dt == float("inf"):
            raise RuntimeError("nothing can run")
        t += dt
        area += dt * sum(alloc.values())
        for v, g in list(alloc.items()):
            if g <= 0:
                continue
            sl, pl = running[v]
            if sl > 1e-9:
                running[v][0] = max(0.0, sl - dt)
            else:
                running[v][1] = max(0.0, pl - dt * g)
            if running[v][0] <= 1e-9 and running[v][1] <= 1e-6:
                del running[v]
                done.add(v)
                for u in users[v]:
                    if u in todo:
                        waiting[u] -= 1
                        if waiting[u] == 0:
                            ready.append(u)
    return t, area / (t * threads) if t else 0.0, peak_mem


def main():
    tsv, outdir, measured = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(measured, encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            bg.COST[r["id"]] = (float(r["cpu_s"]), float(r["serial_s"]), int(r["pmax"]),
                                float(r["mem_gib"]), r["source"])
    bg.G1COST = bg.g1_cost()
    rows = bg.load(tsv)
    nodes, unmatched = bg.build_graph(rows)
    nodes["linux"]["deps"].discard("llvm-lib")
    nodes["zlib-rs"]["deps"] |= {"rust-official"}
    nodes["spirv-llvm-translator"]["deps"].discard("llvm-lib")  # built against the official archive
    nodes["chromium"]["deps"].discard("gtk4")
    cyc = bg.scc(nodes)
    order, users = bg.topo(nodes)
    costs = {v: bg.cost_of(nodes, v) for v in nodes}
    env = bg.STDENV + bg.GEN2_DECLARED
    out = ["# The base's build model, version 2 (scenarios.py, after the second reader)\n"]
    nedges = sum(len(n["deps"]) for n in nodes.values())
    kinds = defaultdict(int)
    for v, n in nodes.items():
        for d in n["deps"]:
            kinds[edge_kind(d, v)] += 1
    out.append(f"- nodes {len(nodes)} (sets g1 and stdenv included), edges {nedges}: run {kinds['run']}, link {kinds['link']}")
    out.append(f"- cycles: {cyc or 'none'}; unordered: {sorted(set(nodes) - set(order)) or 'none'}")
    base = [v for v in nodes if v not in env and v not in ("seed", "g1", "stdenv", "atomos-programs",
                                                          "clang-official", "rust-official")]
    meas_cpu = sum(costs[v][0] for v in base if not costs[v][4].startswith("E"))
    tot_cpu = sum(costs[v][0] for v in base)
    envcpu = sum(costs[v][0] for v in env)
    out.append(f"- processor time: base without the environment {tot_cpu/3600:.1f} vCPU-h (measured {meas_cpu/3600:.1f}, "
               f"of it Chromium {costs['chromium'][0]/3600:.1f}); environment (generation 2) {envcpu/3600:.1f}; "
               f"generation 1 {bg.G1COST[0]/3600:.1f}; atomos's programs {costs['atomos-programs'][0]/3600:.1f} (E)")
    envset = set(env + ["seed", "g1", "stdenv"])
    wc = lambda v: 0.0 if v in envset else bg.wall_at(costs[v], 64)
    length, path, best = bg.critical_path(nodes, order, wc)
    out.append(f"\n## Critical path, environment cached, each recipe at 64 threads: {length/60:.1f} min\n")
    out.append(" -> ".join(f"{v} ({wc(v)/60:.1f})" for v in path if wc(v) > 0))
    out.append("")
    for s in ("systemd", "glib", "mesa", "gtk4", "linux", "openzfs-module", "atomos-programs", "chromium"):
        out.append(f"- earliest finish of {s}: {best[s]/60:.1f} min")
    wfull = lambda v: bg.wall_at(costs[v], 64)
    length2, path2, _ = bg.critical_path(nodes, order, wfull)
    out.append(f"\n## Critical path from nothing, 64 threads: {length2/60:.1f} min\n")
    out.append(" -> ".join(f"{v} ({wfull(v)/60:.1f})" for v in path2 if wfull(v) > 0))

    machines = [(16, 64), (32, 128), (64, 251)]
    def row(name, todo, extra=""):
        todo = sorted(set(todo))
        cpu = sum(costs[v][0] for v in todo)
        cells = []
        for thr, mem in machines:
            mk, util, pm = simulate(nodes, order, users, todo, thr, mem, costs)
            cells.append(f"{mk/3600:.2f} h ({util*100:.0f} %, {pm:.0f} GiB)")
        out.append(f"| {name} | {len(todo)} | {cpu/3600:.1f} | " + " | ".join(cells) + f" | {extra} |")
        return cpu
    out.append("\n## Scenarios (one job server, longest path first, memory grows with tokens)\n")
    out.append("| Scenario | Recipes | vCPU-h | 16 thr / 64 GiB | 32 thr / 128 GiB | 64 thr / 251 GiB | Chromium in it |")
    out.append("|---|---:|---:|---:|---:|---:|---|")
    cold = base + ["clang-official", "rust-official"]
    row("cold base, environment cached", cold, "yes")
    allnodes = [v for v in nodes if v != "atomos-programs"]
    row("from nothing; also any change of the environment (glibc, GCC, Clang, Rust, a core tool, zlib-rs)", allnodes, "yes")
    row("atomos's own programs (E)", ["atomos-programs"], "-")
    row("Chromium point release (cold)", ["chromium"], "yes")
    row("the kernel's point release (kernel and OpenZFS module)", ["linux", "openzfs-module"], "-")
    row("sandbox changed, its derived description the same (canary set)",
        ["gmp", "python3", "glibc", "openssl", "systemd", "coreutils", "zstd", "busybox"], "-")
    out.append("\n## A release of one library: what its key rebuilds (iface changed at the root only)\n")
    out.append("| Library | Rebuilt | vCPU-h | wall at 64 thr | wall at 16 thr | Chromium | the same with every edge `run` (no interface cut-off): rebuilt / vCPU-h |")
    out.append("|---|---:|---:|---:|---:|---|---|")
    yearly = 0.0
    yearly_chromium = 0
    lines = []
    for lib in sorted(RELEASES, key=lambda x: x):
        if lib not in nodes:
            continue
        s = rebuild_set(nodes, users, [lib], {lib})
        s = [v for v in s if v != "atomos-programs"]
        cpu = sum(costs[v][0] for v in s)
        allrun = [v for v in bg.closure_down(users, [lib], nodes) if v != "atomos-programs"]
        cpu_all = sum(costs[v][0] for v in allrun)
        m64 = simulate(nodes, order, users, s, 64, 251, costs)[0]
        m16 = simulate(nodes, order, users, s, 16, 64, costs)[0]
        ch = "yes" if "chromium" in s else "-"
        lines.append((lib, len(s), cpu, m64, m16, ch, len(allrun), cpu_all))
        yearly += RELEASES[lib] * cpu
        yearly_chromium += RELEASES[lib] if "chromium" in s else 0
    for lib, n, cpu, m64, m16, ch, na, ca in lines:
        out.append(f"| {lib} | {n} | {cpu/3600:.1f} | {m64/60:.0f} min | {m16/60:.0f} min | {ch} | {na} / {ca/3600:.1f} |")
    out.append("\n## The same version rebuilt (a measured departure, a switch that leaves the headers alone): interface unchanged\n")
    out.append("| Library | Rebuilt | vCPU-h | wall at 64 thr |\n|---|---:|---:|---:|")
    for lib in ("openssl", "libxml2", "libpng", "pixman", "harfbuzz", "sqlite", "dav1d", "glib", "mesa", "systemd"):
        s = [v for v in rebuild_set(nodes, users, [lib], set()) if v != "atomos-programs"]
        cpu = sum(costs[v][0] for v in s)
        m64 = simulate(nodes, order, users, s, 64, 251, costs)[0]
        out.append(f"| {lib} | {len(s)} | {cpu/3600:.2f} | {m64/60:.0f} min |")
    # yearly
    full = sum(costs[v][0] for v in allnodes)
    out.append("\n## A year of upkeep (E: release counts per project estimated from their cadence)\n")
    out.append(f"- library releases: {yearly/3600:.0f} vCPU-h a year; {yearly_chromium} of them reach Chromium")
    chrom = costs["chromium"][0]
    out.append(f"- Chromium's own releases (45-70 a year): {45*chrom/3600:.0f}-{70*chrom/3600:.0f} vCPU-h")
    env_events = sum(ENV_EVENTS.values())
    out.append(f"- environment events: {env_events} a year ({', '.join(f'{k} {v}' for k, v in ENV_EVENTS.items())});"
               f" each a full rebuild of {full/3600:.1f} vCPU-h: {env_events*full/3600:.0f} vCPU-h unbatched, "
               f"{min(env_events,52)*full/3600:.0f} if at most weekly, {26*full/3600:.0f} if every two weeks")
    # thread sensitivity
    out.append("\n## Threads: the knee (cold base, environment cached)\n")
    out.append("| Threads / memory | Chromium pmax 64 | Chromium pmax 128 |\n|---|---:|---:|")
    for thr, mem in ((16, 64), (24, 96), (32, 128), (48, 192), (64, 251), (96, 384), (128, 512)):
        a = simulate(nodes, order, users, cold, thr, mem, costs)[0]
        c = costs["chromium"]
        costs["chromium"] = (c[0], c[1], 128, c[3], c[4])
        b = simulate(nodes, order, users, cold, thr, mem, costs)[0]
        costs["chromium"] = c
        out.append(f"| {thr} / {mem} GiB | {a/3600:.2f} h | {b/3600:.2f} h |")
    out.append("\n## The workstation with less memory (16 threads)\n")
    for mem in (32, 48, 64):
        a = simulate(nodes, order, users, cold, 16, mem, costs)
        out.append(f"- 16 threads, {mem} GiB: cold base {a[0]/3600:.2f} h, peak use {a[2]:.0f} GiB")
    with open(os.path.join(outdir, "graph-v2.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
