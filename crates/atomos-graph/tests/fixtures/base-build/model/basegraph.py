#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""basegraph: the base's build graph computed from debianexit's recipe list.

Reads debianexit's recipe list, recipes.tsv (308 rows, the plan of decision 0300),
keeps the rows atomos builds or takes finished, maps each row's free-text build-time
libraries and build-host tools to recipe ids through an explicit alias table, adds the
recipes the list names only as host tools (the generation-1 environment and the build
tools), cuts the known cycles by the recipes' own switches, and computes:

  * layers (longest path from the sources), strongly connected components (cycles left),
  * the critical path by processor time and by wall time at unlimited threads,
  * a list-scheduling simulation with one job server across recipes and a memory limit,
    for 16, 32 and 64 threads, for the scenarios of the study (cold from nothing, cold
    base, glibc / OpenSSL / leaf / sandbox / compiler changes).

Costs: measured where a measurement exists (source named in COST), otherwise an
estimate (source "E"). Run:  python3 -I basegraph.py <recipes.tsv> <outdir> [measured.tsv]
"""
import csv
import heapq
import re
import sys
from collections import defaultdict

# --------------------------------------------------------------------------------------
# 1. Recipe ids for the TSV rows (column debian_source, else the upstream name)
# --------------------------------------------------------------------------------------
ROW_ID = {
    "-(binutils)": "binutils", "linux-signed-amd64": "linux", "glibc": "glibc",
    "-(busybox)": "busybox", "-(libbz2-rs)": "libbz2-rs", "-(libfyaml)": "libfyaml",
    "-(zlib-rs)": "zlib-rs", "gcc-14": "gcc", "glib2.0": "glib", "pango1.0": "pango",
    "gtk4": "gtk4", "libadwaita-1": "libadwaita", "gtksourceview5": "gtksourceview",
    "gstreamer1.0": "gstreamer", "gst-plugins-base1.0": "gst-plugins-base",
    "gst-plugins-good1.0": "gst-plugins-good", "gst-plugins-bad1.0": "gst-plugins-bad",
    "gst-plugins-ugly1.0": "gst-plugins-ugly", "gst-libav1.0": "gst-libav",
    "rust-gst-plugin-gtk4": "gst-plugins-rs", "llvm-toolchain-19": "llvm-lib",
    "-(llvm)": "clang-official", "-(rust)": "rust-official", "mpclib3": "mpc",
    "mpfr4": "mpfr", "libpng1.6": "libpng", "libgcrypt20": "libgcrypt",
    "xz-utils": "xz", "libzstd": "zstd", "sqlite3": "sqlite", "lua5.4": "lua",
    "libcap2": "libcap", "libnl3": "libnl", "jpeg-xl": "libjxl", "pam": "linux-pam",
    "rust-zram-generator": "zram-generator", "-(exfatprogs)": "exfatprogs",
    "-(btrfs-progs)": "btrfs-progs", "firmware-nonfree": "linux-firmware",
    "wpa": "wpa_supplicant", "procps": "procps-ng",
}

# --------------------------------------------------------------------------------------
# 2. Alias table: a regular expression over one lower-cased dependency token -> ids.
#    Order matters only for readability; every match is taken.
# --------------------------------------------------------------------------------------
ALIASES = [
    (r"\bglibc\b|libc\.a|linux uapi|^cc$|c compiler|c\+\+|^gcc\b|^g\+\+|libstdc\+\+|libgcc", ["toolchain"]),
    (r"linux uapi headers", ["linux-headers"]),
    (r"util-linux|libmount|libblkid|libuuid", ["util-linux-libs"]),
    (r"libudev|libsystemd|systemd", ["systemd"]),
    (r"zlib", ["zlib-rs"]), (r"bzip2|libbz2", ["libbz2-rs"]),
    (r"zstd", ["zstd"]), (r"\bxz\b|liblzma", ["xz"]), (r"brotli", ["brotli"]),
    (r"openssl|libcrypto", ["openssl"]), (r"nghttp2", ["nghttp2"]), (r"libpsl", ["libpsl"]),
    (r"expat", ["expat"]), (r"libffi", ["libffi"]), (r"pcre2", ["pcre2"]),
    (r"libxcrypt", ["libxcrypt"]), (r"libseccomp", ["libseccomp"]), (r"\bacl\b", ["acl"]),
    (r"\battr\b", ["attr"]), (r"kmod", ["kmod"]), (r"linux-pam|^pam\b|\bpam\b", ["linux-pam"]),
    (r"tpm2-tss", ["tpm2-tss"]), (r"xkbcommon", ["libxkbcommon"]),
    (r"xkeyboard-config", ["xkeyboard-config"]), (r"libmnl", ["libmnl"]),
    (r"libnftnl", ["libnftnl"]), (r"libnl", ["libnl"]), (r"\bdbus|libdbus", ["dbus"]),
    (r"libevent", ["libevent"]), (r"elfutils|libelf", ["elfutils"]),
    (r"\bgmp\b", ["gmp"]), (r"\bmpfr\b", ["mpfr"]), (r"\bmpc\b", ["mpc"]),
    (r"nspr", ["nspr"]), (r"sqlite", ["sqlite"]), (r"\bnss\b", ["nss"]),
    (r"libsndfile", ["libsndfile"]), (r"libogg", ["libogg"]), (r"libvorbis", ["libvorbis"]),
    (r"\bopus\b", ["opus"]), (r"\bflac\b", ["flac"]), (r"\blame\b", ["lame"]),
    (r"mpg123", ["mpg123"]), (r"libvpx", ["libvpx"]), (r"x264", ["x264"]),
    (r"x265", ["x265"]), (r"svt-av1", ["svt-av1"]), (r"dav1d", ["dav1d"]),
    (r"ffmpeg", ["ffmpeg"]), (r"libass", ["libass"]), (r"libunibreak", ["libunibreak"]),
    (r"fribidi", ["fribidi"]), (r"harfbuzz", ["harfbuzz"]), (r"freetype", ["freetype"]),
    (r"fontconfig", ["fontconfig"]), (r"pangoft2|\bpango\b", ["pango"]),
    (r"cairo", ["cairo"]), (r"pixman", ["pixman"]), (r"libpng", ["libpng"]),
    (r"libjpeg", ["libjpeg-turbo"]), (r"libtiff|\btiff\b", ["tiff"]), (r"lcms2", ["lcms2"]),
    (r"highway", ["highway"]), (r"libthai", ["libthai"]), (r"libdatrie|trietool", ["libdatrie"]),
    (r"\bglib\b|glib-compile|gdbus-codegen", ["glib"]), (r"libxml2", ["libxml2"]),
    (r"gdk-pixbuf", ["gdk-pixbuf"]), (r"graphene", ["graphene"]), (r"libepoxy", ["libepoxy"]),
    (r"vulkan-loader", ["vulkan-loader"]), (r"vulkan-headers", ["vulkan-headers"]),
    (r"libdrm", ["libdrm"]), (r"libglvnd", ["libglvnd"]), (r"\bmesa\b", ["mesa"]),
    (r"wayland-protocols|protocols>=", ["wayland-protocols"]),
    (r"\bwayland\b|wayland-scanner", ["wayland"]), (r"libva\b", ["libva"]),
    (r"intel-gmmlib|gmmlib", ["intel-gmmlib"]), (r"libgudev", ["libgudev"]),
    (r"libevdev", ["libevdev"]), (r"libwacom", ["libwacom"]),
    (r"gstreamer>=|gstreamer1\.0\b|^gstreamer\b", ["gstreamer"]),
    (r"gst-plugins-base|gstgl", ["gst-plugins-base"]), (r"\borc\b", ["orc"]),
    (r"gtk4|^gtk\b", ["gtk4"]), (r"alsa-lib", ["alsa-lib"]), (r"pulseaudio|libpulse", ["pulseaudio"]),
    (r"pipewire", ["pipewire"]), (r"at-spi2", ["at-spi2-core"]), (r"lua", ["lua"]),
    (r"libgpg-error", ["libgpg-error"]), (r"shared-mime-info", ["shared-mime-info"]),
    (r"hicolor", ["hicolor-icon-theme"]), (r"\bllvm\b", ["llvm-lib"]),
    (r"libtirpc", ["libtirpc"]), (r"ncurses", ["ncurses"]), (r"libcap-ng", ["libcap-ng"]),
    (r"spirv-tools", ["spirv-tools"]),
    # build-host tools (names from the host_tools column)
    (r"python3|python", ["python3"]), (r"\bmeson\b", ["meson"]), (r"ninja", ["ninja"]),
    (r"cmake", ["cmake"]), (r"perl", ["perl"]), (r"nasm|yasm", ["nasm"]),
    (r"bison", ["bison"]), (r"\bflex\b", ["flex"]), (r"\bm4\b", ["m4"]), (r"gperf", ["gperf"]),
    (r"pkg-config|pkgconf", ["pkgconf"]), (r"\bmake\b", ["make"]), (r"gawk|\bawk\b", ["gawk"]),
    (r"autoconf|automake|libtool|autogen", ["autotools"]), (r"gettext|msgfmt", ["gettext"]),
    (r"glslc|shaderc", ["shaderc"]), (r"glslangvalidator|glslang", ["glslang"]),
    (r"cargo-c", ["cargo-c"]), (r"\bbindgen", ["bindgen"]), (r"cbindgen", ["cbindgen"]),
    (r"rustc|cargo|\brust\b", ["rust-official"]), (r"mako", ["py-mako"]),
    (r"pyyaml", ["py-pyyaml"]), (r"jinja2", ["py-jinja2"]), (r"pyelftools", ["py-pyelftools"]),
    (r"spirv-llvm-translator", ["spirv-llvm-translator"]), (r"\bbc\b", ["bc"]),
    (r"cpio", ["cpio"]), (r"\bsed\b", ["sed"]), (r"\bsh\b|^sh\+", ["dash"]),
    (r"\bclang\b|llvm=1", ["clang-official"]),
]
# tokens that are no dependency at all (notes, optional or off switches, run time only)
IGNORE = re.compile(r"^-$|^none|^$|optional|not needed|run time|runtime|at image build|"
                    r"maintainer mode|unless|only if|only with|setcap|systemd-sysusers on build|"
                    r"xmlto|xsltproc|texinfo|asciidoc|ragel|ministream|vendored|bundled|"
                    r"crates |anyhow|clap|liboverdrop|rust-ini|^log$|fasteval|headers \(egl\)|"
                    r"sh\+make|grep;|\bsed\b.*grep|ukify|rdfind|gnu parallel|\bcat\b|"
                    r"iso c\+\+14 compiler|isl|binutils|unit dirs|libidn2|unverified|all host only|^e\)$|^r1\)$|"
                    r"host tools only|recommended|text::template|cc for jimsh|build host only|scanner\)|"
                    r"cc/ld for the link step|host tic")

# cuts of known cycles, by the projects' own switches (each a recipe fact to keep)
CUTS = {
    ("freetype", "harfbuzz"): "FreeType's -Dharfbuzz=dynamic (FreeType >= 2.14.0 loads HarfBuzz at run time; the list pins 2.15.0)",
    ("glib", "gobject-introspection"): "introspection off in every recipe (debianexit 1.5)",
    ("util-linux-libs", "systemd"): "util-linux built twice from one release: libraries (no systemd) before systemd, programs after",
    ("glibc", "gcc"): "gcc-pass1 (C only, static libgcc) builds glibc; the full GCC after (generation 1 only)",
    ("libepoxy", "gtk4"): "none needed (no edge back)",
    ("chromium", "clang-official"): "Chromium builds with its own DEPS toolchain (0300 point 2), not the line's",
    ("chromium", "rust-official"): "Chromium builds with its own DEPS toolchain",
    ("chromium", "llvm-lib"): "Chromium builds with its own DEPS toolchain",
    ("dbus", "systemd"): "libdbus only, -Dsystemd=disabled (no edge)",
}

# --------------------------------------------------------------------------------------
# 3. Recipes the list names only as host tools, the toolchain's pieces, and rows the
#    list lacks (OpenZFS, highway, the SDK's own consumers). deps = (build libs, tools)
# --------------------------------------------------------------------------------------
EXTRA = {
    # the toolchain (generation 2 = what every recipe gets); generation 1 is derived
    "linux-headers": ([], ["make", "dash", "coreutils", "sed"]),
    "gcc-pass1": ([], ["binutils"]),
    # POSIX core and interpreters of the environment ("stdenv")
    "make": ([], []), "dash": ([], []), "coreutils": ([], []), "sed": ([], []),
    "grep": ([], []), "gawk": ([], []), "findutils": ([], []), "diffutils": ([], []),
    "tar": ([], []), "gzip": ([], []), "xz": ([], []), "zstd": ([], []), "m4": ([], []),
    "bison": ([], ["m4"]), "flex": ([], ["m4", "bison"]), "perl": ([], []),
    "python3": ([], []), "pkgconf": ([], []),
    # build tools: ordinary recipes in the base graph, never shipped
    "meson": ([], ["python3"]), "ninja": ([], ["python3"]), "cmake": ([], []),
    "gperf": ([], []), "nasm": ([], ["python3"]), "bc": ([], []), "cpio": ([], []),
    "autotools": ([], ["perl", "m4"]), "gettext": ([], []),
    "py-mako": ([], ["python3"]), "py-pyyaml": ([], ["python3"]),
    "py-jinja2": ([], ["python3"]), "py-pyelftools": ([], ["python3"]),
    "spirv-headers": ([], ["cmake", "ninja"]),
    "spirv-tools": (["spirv-headers"], ["cmake", "ninja", "python3"]),
    "glslang": (["spirv-tools"], ["cmake", "ninja", "python3"]),
    "shaderc": (["glslang", "spirv-tools"], ["cmake", "ninja", "python3"]),
    "spirv-llvm-translator": (["llvm-lib", "spirv-headers"], ["cmake", "ninja"]),
    "cargo-c": ([], ["rust-official"]), "bindgen": ([], ["rust-official", "clang-official"]),
    "cbindgen": ([], ["rust-official"]),
    "wayland-protocols": ([], ["meson", "ninja", "wayland"]),
    "vulkan-headers": ([], ["cmake"]), "highway": ([], ["cmake", "ninja"]),
    "util-linux-libs": ([], ["pkgconf"]),
    "jemalloc": ([], ["autotools"]),
    "openzfs-userland": (["libtirpc", "zlib-rs", "openssl", "util-linux-libs", "systemd"], ["autotools", "pkgconf"]),
    "openzfs-module": (["linux"], ["autotools"]),
    "atomos-programs": (["gtk4", "libadwaita", "gtksourceview", "gst-plugins-base", "openssl",
                         "jemalloc", "linux-pam", "zstd", "xz", "tpm2-tss", "openzfs-userland",
                         "pipewire", "libinput", "libxkbcommon", "mesa", "systemd"],
                        ["rust-official", "pkgconf"]),
    "seed": ([], []), "clang-official": ([], []), "rust-official": ([], []),
}
# explicit additions to the list's dependency text (missing or only in notes)
ADD_DEPS = {
    "gcc": ["gmp", "mpfr", "mpc", "glibc", "binutils"],
    "glibc": ["linux-headers", "gcc-pass1", "binutils"],
    "mesa": ["spirv-llvm-translator", "glslang", "py-mako", "py-pyyaml", "bindgen", "cbindgen",
             "wayland-protocols", "vulkan-headers", "llvm-lib", "libdrm", "libglvnd", "wayland",
             "elfutils", "expat", "zlib-rs", "zstd", "systemd", "bison", "flex"],
    "gtk4": ["shaderc", "wayland-protocols", "gettext"],
    "linux": ["bc", "flex", "bison", "perl", "openssl", "elfutils", "cpio", "zstd", "kmod", "clang-official"],
    "systemd": ["util-linux-libs", "py-jinja2", "py-pyelftools", "gperf"],
    "util-linux": ["util-linux-libs", "systemd", "ncurses"],
    "libjxl": ["highway"],
    "chromium": ["gtk4", "pipewire", "nss", "nspr", "pulseaudio", "at-spi2-core", "mesa"],
    "gst-plugins-rs": ["cargo-c", "rust-official"],
    "zlib-rs": ["rust-official", "cargo-c"], "libbz2-rs": ["rust-official", "cargo-c"],
    "zram-generator": ["rust-official"],
    "glib": ["gettext"], "xkeyboard-config": ["gettext"],
    "gsettings-desktop-schemas": ["glib"],
}
# what each set of recipes is
STDENV = ["linux-headers", "binutils", "gmp", "mpfr", "mpc", "glibc", "gcc", "make", "dash",
          "coreutils", "sed", "grep", "gawk", "findutils", "diffutils", "tar", "gzip", "xz",
          "zstd"]
# built in generation 2 from the generation-1 root like the core, but mounted only for the
# recipes that declare them (so a new Python rebuilds only the recipes that run Python)
GEN2_DECLARED = ["m4", "bison", "flex", "perl", "python3", "pkgconf"]
RUST = {"zlib-rs", "libbz2-rs", "zram-generator", "gst-plugins-rs", "cargo-c", "bindgen",
        "cbindgen", "atomos-programs", "mesa"}
DATA = {"tzdata", "wireless-regdb", "xkeyboard-config", "alsa-ucm-conf", "gsettings-desktop-schemas",
        "adwaita-icon-theme", "hicolor-icon-theme", "linux-firmware", "amd64-microcode",
        "intel-microcode", "firmware-sof", "fonts-cantarell", "fonts-dejavu", "dns-root-data",
        "wayland-protocols", "vulkan-headers", "spirv-headers", "meson", "py-mako", "py-pyyaml",
        "py-jinja2", "py-pyelftools", "autotools"}

# --------------------------------------------------------------------------------------
# 4. Costs: (cpu_s, serial_s, pmax, mem_gib, source). cpu_s = user+sys vCPU-seconds of a
#    cold build; serial_s = the part that runs on one thread (configure, final links,
#    install); pmax = the parallelism the build can use; mem_gib = peak at pmax.
# --------------------------------------------------------------------------------------
G = "giants.md (withoutdebian, atomos-build8, 2026-12-22/23)"
COST = {
    "chromium": (110520, 700, 64, 37.4, G + ": 30.65 vCPU-h, final link 606 s, 37.4 GiB at -j64"),
    "gcc": (6300, 400, 24, 6.0, "E from " + G + " (bootstrap 5.22 vCPU-h, mean parallelism 8.6); one native stage ~ 1/3"),
    "gcc-g1": (18792, 900, 16, 18.1, G + ": 3-stage bootstrap 5.22 vCPU-h, mean parallelism 8.6"),
    "gcc-pass1": (1800, 150, 32, 3.0, "E (all-gcc + static libgcc, C only); 0229 chain timings"),
    "linux": (9000, 150, 64, 5.0, "E between " + G + " defconfig 0.48 and Debian config 4.64 vCPU-h"),
    "llvm-lib": (3600, 60, 64, 12.0, "E (X86 only, static, no tools); " + G + " X86+AMDGPU dylib 1.82 vCPU-h"),
    "mesa": (1476, 40, 64, 7.5, G + ": 0.41 vCPU-h"),
    "spirv-tools": (700, 20, 64, 3.0, "E from " + G + " (SPIRV-Tools+translator+glslang+libdrm+wayland 0.32 vCPU-h)"),
    "spirv-llvm-translator": (250, 20, 64, 2.0, "E (same set)"),
    "glslang": (250, 20, 64, 2.0, "E (same set)"),
    "glib": (288, 15, 64, 1.5, G + ": 0.08 vCPU-h"),
    "gtk4": (1296, 20, 64, 4.0, G + ": 0.36 vCPU-h (Vulkan off; shaderc adds E)"),
    "libadwaita": (216, 10, 64, 1.0, G + ": 0.06 vCPU-h"),
    "glibc": (792, 60, 16, 0.7, G + ": 0.22 vCPU-h"),
    "systemd": (648, 15, 64, 1.3, G + ": 0.18 vCPU-h"),
    "openzfs-module": (1500, 40, 64, 2.0, "E (effectpool 2026-12-23: 187.8 s wall in the flagship's build phase)"),
    "openzfs-userland": (1500, 60, 32, 2.0, "E"),
    "atomos-programs": (60000, 600, 64, 60.0, "E (workspace release build, fat LTO, one codegen unit: to measure)"),
    "python3": (700, 60, 32, 1.0, "E (plain; PGO+LTO about 4x)"),
    "perl": (400, 90, 16, 0.5, "E (Configure is serial)"),
    "cmake": (1500, 150, 64, 2.0, "E (bootstrap serial)"),
    "openssl": (900, 60, 32, 1.0, "E"),
    "ffmpeg": (1800, 90, 64, 3.0, "E"),
    "x265": (700, 20, 64, 1.5, "E"), "svt-av1": (900, 20, 64, 2.0, "E"),
    "dav1d": (150, 10, 64, 0.5, "E"), "libvpx": (400, 30, 64, 1.0, "E"), "x264": (200, 20, 32, 0.5, "E"),
    "libjxl": (1200, 30, 64, 3.0, "E"), "highway": (300, 20, 64, 1.0, "E"),
    "harfbuzz": (500, 15, 64, 2.0, "E"), "cairo": (200, 15, 64, 1.0, "E"), "pango": (150, 10, 64, 1.0, "E"),
    "intel-media-driver": (2400, 30, 64, 4.0, "E (about 1 M lines of C++)"),
    "gst-plugins-rs": (2400, 300, 32, 6.0, "E (gtk4-rs and gstreamer-rs crate trees, release LTO)"),
    "cargo-c": (3000, 200, 32, 4.0, "E (the cargo crate tree)"),
    "bindgen": (600, 60, 32, 2.0, "E"), "cbindgen": (400, 60, 32, 1.5, "E"),
    "zram-generator": (300, 60, 16, 1.0, "E"), "zlib-rs": (200, 60, 8, 1.0, "E"), "libbz2-rs": (150, 50, 8, 1.0, "E"),
    "nss": (900, 120, 32, 1.5, "E"), "sqlite": (150, 60, 2, 0.5, "E (one amalgamated translation unit)"),
    "binutils": (900, 60, 32, 1.0, "E"), "elfutils": (400, 40, 32, 1.0, "E"),
    "util-linux": (600, 60, 32, 1.0, "E"), "util-linux-libs": (200, 60, 32, 0.5, "E"),
    "coreutils": (400, 70, 32, 0.5, "E (gnulib configure)"), "gettext": (1200, 150, 16, 1.0, "E (gnulib configure)"),
    "gst-plugins-bad": (900, 20, 64, 2.0, "E"), "gst-plugins-good": (500, 20, 64, 1.5, "E"),
    "gst-plugins-base": (400, 20, 64, 1.5, "E"), "gstreamer": (200, 15, 64, 1.0, "E"),
    "pipewire": (400, 15, 64, 1.5, "E"), "e2fsprogs": (300, 40, 32, 0.5, "E"),
    "openssh": (300, 45, 32, 0.5, "E"), "curl": (300, 45, 32, 0.5, "E"), "ncurses": (200, 60, 16, 0.5, "E"),
    "smartmontools": (200, 30, 16, 0.5, "E"), "gtksourceview": (300, 10, 64, 1.0, "E"),
    "shaderc": (200, 20, 64, 1.0, "E"), "gmp": (250, 40, 16, 0.3, "E"), "mpfr": (150, 30, 16, 0.3, "E"),
    "busybox": (150, 20, 32, 0.3, "E"), "pulseaudio": (300, 15, 64, 1.0, "E"),
    "alsa-lib": (200, 30, 32, 0.5, "E"), "libjpeg-turbo": (150, 15, 32, 0.5, "E"),
    "libwebp": (150, 15, 32, 0.5, "E"), "tiff": (150, 15, 32, 0.5, "E"), "opus": (150, 10, 32, 0.3, "E"),
    "ninja": (60, 15, 16, 0.3, "E"), "nasm": (120, 20, 16, 0.3, "E"), "gawk": (120, 30, 16, 0.3, "E"),
    "findutils": (150, 50, 16, 0.3, "E (gnulib configure)"), "grep": (100, 45, 16, 0.3, "E (gnulib configure)"),
    "sed": (80, 45, 16, 0.3, "E (gnulib configure)"), "diffutils": (100, 45, 16, 0.3, "E (gnulib configure)"),
    "tar": (150, 50, 16, 0.3, "E (gnulib configure)"), "gzip": (60, 35, 16, 0.3, "E (gnulib configure)"),
    "xz": (120, 30, 16, 0.3, "E"), "zstd": (200, 5, 32, 0.5, "E"), "bison": (120, 40, 16, 0.3, "E"),
    "flex": (60, 30, 16, 0.3, "E"), "m4": (60, 35, 16, 0.3, "E"), "make": (60, 20, 8, 0.2, "E"),
    "dash": (30, 15, 8, 0.1, "E"), "pkgconf": (30, 15, 8, 0.1, "E"), "linux-headers": (30, 20, 8, 0.2, "E"),
    "mpc": (40, 20, 8, 0.2, "E"),
}
FETCH = {"seed": (90, 90, 1, 0.5, "E: fetch, check against signed Release, unpack ~40 .debs"),
         "clang-official": (60, 60, 1, 0.5, "E: fetch and verify the attested release"),
         "rust-official": (40, 40, 1, 0.5, "E: fetch and verify")}


def default_cost(rid, build_system):
    if rid in FETCH:
        return FETCH[rid]
    if rid in DATA or "take finished" in build_system:
        return (10, 10, 1, 0.1, "E (data or finished)")
    bs = build_system.lower()
    if "meson" in bs:
        return (100, 10, 32, 0.5, "E (small meson project)")
    if "cmake" in bs:
        return (150, 20, 32, 0.5, "E (small CMake project)")
    if "cargo" in bs:
        return (300, 60, 16, 1.0, "E (small cargo project)")
    return (150, 40, 16, 0.3, "E (small autotools/make project)")


# --------------------------------------------------------------------------------------
def tokens(text):
    text = re.sub(r"\([^)]*\)", lambda m: " " + m.group(0) + " ", text)
    for raw in re.split(r"[;,]|\s\+\s", text):
        t = raw.strip().lower()
        if t:
            yield t


def match(token):
    ids = []
    for pat, targets in ALIASES:
        if re.search(pat, token):
            for t in targets:
                if t not in ids:
                    ids.append(t)
    return ids


def load(path):
    rows = {}
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            st = r["status"]
            if not (st.startswith("build") or st.startswith("interim") or st.startswith("take")):
                continue
            src = r["debian_source"].strip()
            rid = ROW_ID.get(src, src.strip("-()").strip())
            if not rid or rid == "-":
                continue
            rows[rid] = r
    return rows


def build_graph(rows):
    nodes = {}
    unmatched = defaultdict(list)
    for rid, r in rows.items():
        deps, tools = set(), set()
        for col, into in (("build_deps", deps), ("host_tools", tools)):
            for t in tokens(r[col]):
                if IGNORE.search(t):
                    continue
                ids = match(t)
                if ids:
                    into.update(ids)
                else:
                    unmatched[rid].append(f"{col}: {t}")
        kind = "take" if r["status"].startswith("take") else (
            "interim" if r["status"].startswith("interim") else "build")
        nodes[rid] = {"deps": deps | tools, "kind": kind, "bs": r["build_system"],
                      "version": r["version"], "layer_tsv": r["layer"]}
    for rid, (d, t) in EXTRA.items():
        n = nodes.setdefault(rid, {"deps": set(), "kind": "tool", "bs": "", "version": "", "layer_tsv": ""})
        n["deps"] |= set(d) | set(t)
        if rid in ("seed", "clang-official", "rust-official"):
            n["kind"] = "fetched"
    for rid, d in ADD_DEPS.items():
        nodes[rid]["deps"] |= set(d)
    # "toolchain" in the text means the environment every recipe has anyway
    for rid, n in nodes.items():
        n["deps"].discard("toolchain")
        n["deps"].discard(rid)
    # every recipe outside the environment gets the environment and its compiler
    for rid, n in nodes.items():
        if rid in STDENV or rid in GEN2_DECLARED or n["kind"] == "fetched":
            continue
        n["deps"].add("stdenv")
        if n["kind"] not in ("take",) and rid not in DATA and rid != "chromium":
            n["deps"].add("clang-official")
        if rid in RUST:
            n["deps"].add("rust-official")
    # cuts
    for (a, b), why in CUTS.items():
        nodes.get(a, {"deps": set()})["deps"].discard(b)
        nodes.get(b, {"deps": set()})["deps"].discard(a) if (b, a) in CUTS else None
    nodes["freetype"]["deps"].discard("harfbuzz")
    nodes["glibc"]["deps"].discard("gcc")
    nodes["util-linux-libs"]["deps"].discard("systemd")
    for n in nodes.values():
        n["deps"].discard("binutils") if False else None
    # environment internals: the stdenv recipes depend on the toolchain recipes before them
    for rid in STDENV + GEN2_DECLARED:
        nodes[rid]["deps"] = {"g1", "clang-official"}
    nodes["gcc"]["deps"] |= {"glibc", "gmp", "mpfr", "mpc", "binutils"}
    nodes["mpfr"]["deps"] |= {"gmp"}
    nodes["mpc"]["deps"] |= {"gmp", "mpfr"}
    nodes["g1"] = {"deps": {"seed", "clang-official", "rust-official"}, "kind": "set", "bs": "",
                   "version": "", "layer_tsv": ""}
    nodes["stdenv"] = {"deps": set(STDENV), "kind": "set", "bs": "", "version": "", "layer_tsv": ""}
    nodes.pop("gcc-pass1", None)  # generation 1 only
    for n in nodes.values():
        n["deps"].discard("gcc-pass1")
    return nodes, unmatched


def scc(nodes):
    index, low, onstack, stack, out = {}, {}, set(), [], []
    counter = [0]
    sys.setrecursionlimit(10000)

    def visit(v):
        index[v] = low[v] = counter[0]
        counter[0] += 1
        stack.append(v)
        onstack.add(v)
        for w in nodes[v]["deps"]:
            if w not in nodes:
                continue
            if w not in index:
                visit(w)
                low[v] = min(low[v], low[w])
            elif w in onstack:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                onstack.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                out.append(sorted(comp))
    for v in sorted(nodes):
        if v not in index:
            visit(v)
    return out


def topo(nodes):
    indeg = {v: 0 for v in nodes}
    users = defaultdict(list)
    for v, n in nodes.items():
        for d in n["deps"]:
            if d in nodes:
                indeg[v] += 1
                users[d].append(v)
    q = sorted(v for v, k in indeg.items() if k == 0)
    order = []
    while q:
        v = q.pop(0)
        order.append(v)
        for u in users[v]:
            indeg[u] -= 1
            if indeg[u] == 0:
                q.append(u)
    return order, users


def cost_of(nodes, rid):
    n = nodes[rid]
    if rid == "stdenv":
        return (0, 0, 1, 0, "set")
    if rid == "g1":
        return G1COST
    return COST.get(rid) or default_cost(rid, n["bs"] + (" take finished" if n["kind"] == "take" else ""))


G1COST = None


def g1_cost():
    """Generation 1: the environment built once in the seed root. The toolchain chain is
    serial (binutils -> GCC pass 1 -> glibc -> GCC with its own 3-stage bootstrap); the
    core tools build beside GCC's bootstrap."""
    chain = ["binutils", "gcc-pass1", "linux-headers", "glibc", "gcc-g1"]
    cpu = sum(COST[c][0] for c in chain)
    rest = [r for r in STDENV + GEN2_DECLARED if r not in ("binutils", "linux-headers", "glibc", "gcc")]
    cpu += sum((COST.get(r) or (150, 40, 16, 0.3, ""))[0] for r in rest)
    serial = sum(wall_at(COST[c], 64) for c in chain)
    return (cpu, serial, 64, 18.1, "E: generation 1 = sum of its recipes; serial = its toolchain chain at 64 threads")


def wall_at(c, threads):
    cpu, serial, pmax, _, _ = c
    return serial + max(cpu - serial, 0) / max(1, min(pmax, threads))


def critical_path(nodes, order, weight):
    best, prev = {}, {}
    for v in order:
        b, p = 0.0, None
        for d in nodes[v]["deps"]:
            if d in best and best[d] > b:
                b, p = best[d], d
        best[v] = b + weight(v)
        prev[v] = p
    end = max(best, key=best.get)
    path = [end]
    while prev[path[-1]]:
        path.append(prev[path[-1]])
    return best[end], list(reversed(path)), best


def simulate(nodes, order, users, todo, threads, mem_gib, costs, policy="cp"):
    """Fluid list scheduling: one job server of `threads` tokens across recipes; a recipe
    in its serial part takes one token, in its parallel part up to pmax; tokens go to
    the running recipes by priority (longest remaining path first); a recipe starts when
    its dependencies are done, a token is free and its memory peak fits."""
    todo = set(todo)
    # priority: bottom level by wall at full width
    bl = {}
    for v in reversed(order):
        w = wall_at(costs[v], threads) if v in todo else 0.0
        bl[v] = w + max((bl[u] for u in users[v] if u in todo), default=0.0)
    waiting = {v: sum(1 for d in nodes[v]["deps"] if d in todo) for v in todo}
    ready = [v for v in todo if waiting[v] == 0]
    running = {}  # v -> [serial_left, par_left]
    t, done, busy_area = 0.0, set(), 0.0
    if policy == "layers":
        layer = {}
        for v in order:
            layer[v] = 1 + max((layer[d] for d in nodes[v]["deps"] if d in layer and d in todo), default=-1)
    while len(done) < len(todo):
        # admit
        if policy == "layers":
            cur = min((layer[v] for v in todo - done), default=0)
            cand = sorted([v for v in ready if layer[v] == cur], key=lambda v: -bl[v])
        else:
            cand = sorted(ready, key=lambda v: -bl[v])
        used_mem = sum(costs[v][3] for v in running)
        for v in cand:
            if len(running) >= threads:
                break
            if used_mem + costs[v][3] > mem_gib and running:
                continue
            c = costs[v]
            running[v] = [c[1], max(c[0] - c[1], 0.0)]
            used_mem += c[3]
            ready.remove(v)
        # allocate tokens by priority
        alloc, free = {}, threads
        for v in sorted(running, key=lambda v: -bl[v]):
            sl, pl = running[v]
            want = 1 if sl > 1e-9 else min(costs[v][2], threads)
            g = min(want, free)
            alloc[v] = g
            free -= g
        # next event
        dt = float("inf")
        for v, g in alloc.items():
            if g <= 0:
                continue
            sl, pl = running[v]
            dt = min(dt, sl if sl > 1e-9 else pl / g)
        if dt == float("inf"):
            raise RuntimeError("deadlock: nothing can run (memory too small?)")
        t += dt
        busy_area += dt * sum(alloc.values())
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
    return t, busy_area / (t * threads) if t else 0.0


def closure_down(users, roots, nodes):
    seen, st = set(), list(roots)
    while st:
        v = st.pop()
        if v in seen:
            continue
        seen.add(v)
        st.extend(users[v])
    return seen


def main():
    tsv, outdir = sys.argv[1], sys.argv[2]
    if len(sys.argv) > 3:
        with open(sys.argv[3], encoding="utf-8") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                COST[r["id"]] = (float(r["cpu_s"]), float(r["serial_s"]), int(r["pmax"]),
                                 float(r["mem_gib"]), r["source"])
    global G1COST
    G1COST = g1_cost()
    rows = load(tsv)
    nodes, unmatched = build_graph(rows)
    cyc = scc(nodes)
    order, users = topo(nodes)
    missing = sorted({d for n in nodes.values() for d in n["deps"] if d not in nodes})
    costs = {v: cost_of(nodes, v) for v in nodes}
    out = []
    out.append(f"# The base's build graph (computed by basegraph.py)\n")
    out.append(f"- recipes and tools: {len(nodes) - 1} nodes (+ the set 'stdenv'); edges: "
               f"{sum(len(n['deps']) for n in nodes.values())}")
    out.append(f"- cycles left after the cuts: {cyc if cyc else 'none'}")
    out.append(f"- dependencies naming no node: {missing if missing else 'none'}")
    out.append(f"- unordered (in a cycle): {sorted(set(nodes) - set(order)) or 'none'}")
    total = sum(costs[v][0] for v in nodes)
    measured = sum(costs[v][0] for v in nodes if not costs[v][4].startswith("E"))
    out.append(f"- processor time, cold base (generation 2 and everything after; generation 1 extra): "
               f"{total/3600:.1f} vCPU-h, of it measured {measured/3600:.1f} vCPU-h")
    # layers
    layer = {}
    for v in order:
        layer[v] = 1 + max((layer[d] for d in nodes[v]["deps"] if d in layer), default=-1)
    out.append("\n## Layers (longest path from a source; a recipe can start when its own inputs are done, never waiting for its layer)\n")
    out.append("| Layer | Count | Recipes |\n|---:|---:|---|")
    by = defaultdict(list)
    for v, l in layer.items():
        by[l].append(v)
    for l in sorted(by):
        out.append(f"| {l} | {len(by[l])} | {', '.join(sorted(by[l]))} |")
    # critical paths
    for label, w in (("processor time", lambda v: costs[v][0]),
                     ("wall at unlimited threads", lambda v: wall_at(costs[v], 10**6)),
                     ("wall, each recipe at 64 threads", lambda v: wall_at(costs[v], 64))):
        length, path, _ = critical_path(nodes, order, w)
        out.append(f"\n## Critical path by {label}: {length/60:.1f} min\n")
        out.append(" -> ".join(f"{v} ({w(v)/60:.1f})" for v in path))
    # the chain to the last desktop recipe without Chromium, and the kernel chain
    for sink in ("gtk4", "linux", "openzfs-module", "atomos-programs"):
        _, _, best = critical_path(nodes, order, lambda v: wall_at(costs[v], 64))
        out.append(f"\n- earliest finish of {sink} at 64 threads each, unlimited machines: {best[sink]/60:.1f} min")
    # the same with the environment cached (seed, generation 1 and 2 cost nothing)
    envset = set(STDENV + GEN2_DECLARED + ["seed", "g1", "stdenv"])
    wc = lambda v: 0.0 if v in envset else wall_at(costs[v], 64)
    length, path, best = critical_path(nodes, order, wc)
    out.append(f"\n## Critical path, environment cached, each recipe at 64 threads: {length/60:.1f} min\n")
    out.append(" -> ".join(f"{v} ({wc(v)/60:.1f})" for v in path if wc(v) > 0))
    for sink in ("gtk4", "linux", "openzfs-module", "mesa", "glib", "systemd", "atomos-programs", "chromium"):
        out.append(f"- earliest finish of {sink}, environment cached: {best[sink]/60:.1f} min")
    # scenarios
    base = [v for v in nodes if v not in ("seed", "g1", "atomos-programs")]
    scen = {}
    env = STDENV + GEN2_DECLARED
    def down(roots):
        return [v for v in closure_down(users, roots, nodes) if v != "atomos-programs"]
    def direct(root):
        return [root] + [u for u in users[root] if u not in ("atomos-programs", "stdenv")]
    scen["cold base (environment cached)"] = [v for v in base if v not in env and v != "stdenv"]
    scen["cold from nothing (gen 1 + gen 2 + base); also a new Clang"] = base + ["seed", "g1"]
    scen["glibc changed, interface changed (worst: all below glibc)"] = [v for v in down(["glibc"])]
    scen["glibc changed, interface same (best: glibc + its static users)"] = ["glibc", "busybox"]
    scen["OpenSSL point, everything below it (no cut-off)"] = down(["openssl"])
    scen["OpenSSL point, direct users rebuilt, outputs cut off below"] = direct("openssl")
    scen["a leaf changed (libpng, everything below; no cut-off)"] = down(["libpng"])
    scen["a leaf changed (libpng, interface same)"] = ["libpng"]
    scen["Python changed (declared users; outputs cut off below)"] = direct("python3")
    scen["Rust changed, no interface keys (everything below the Rust recipes)"] = down(["rust-official"])
    scen["Rust changed, interface keys (Rust recipes and their tool users)"] = [v for v in nodes if v in RUST and v != "atomos-programs"]
    scen["sandbox changed, environment description same (canary set)"] = ["zstd", "glibc", "python3", "openssl", "glib", "gmp", "dash", "busybox"]
    scen["Chromium point release (cold, no compiler cache)"] = ["chromium"]
    scen["atomos's own programs (E, to measure)"] = ["atomos-programs"]
    machines = [(16, 64), (32, 128), (64, 251)]
    out.append("\n## Scenarios: makespan with one job server across recipes (critical path first), memory-limited\n")
    out.append("| Scenario | Recipes | vCPU-h | 16 thr / 64 GiB | 32 thr / 128 GiB | 64 thr / 251 GiB | 64 thr, layer by layer (no job server across layers) |")
    out.append("|---|---:|---:|---:|---:|---:|---:|")
    for name, todo in scen.items():
        todo = sorted(set(v for v in todo if v in nodes and v != "stdenv") | ({"stdenv"} if "stdenv" in todo or "nothing" in name else set()))
        cpu = sum(costs[v][0] for v in todo)
        cells = []
        for thr, mem in machines:
            mk, util = simulate(nodes, order, users, todo, thr, mem, costs)
            cells.append(f"{mk/3600:.2f} h ({util*100:.0f} %)")
        mk, util = simulate(nodes, order, users, todo, 64, 251, costs, policy="layers")
        cells.append(f"{mk/3600:.2f} h ({util*100:.0f} %)")
        out.append(f"| {name} | {len(todo)} | {cpu/3600:.1f} | " + " | ".join(cells) + " |")
    out.append("\n(percent = mean use of the threads; generation 1 in 'cold from nothing' is counted as the "
               "environment's recipes once more at the bootstrap's cost; see the report)\n")
    # generation 1 cost
    out.append(f"- generation 1 (environment built in the seed, GCC with its 3-stage bootstrap and pass 1): {G1COST[0]/3600:.1f} vCPU-h, serial chain {G1COST[1]/60:.0f} min")
    envcpu = sum(costs[v][0] for v in env)
    out.append(f"- generation 2 (the environment rebuilt in generation 1's root, GCC one native stage): {envcpu/3600:.1f} vCPU-h")
    # node table
    out.append("\n## Nodes\n\n| Recipe | Kind | Layer | cpu s | serial s | pmax | mem GiB | Cost source | Inputs |\n|---|---|---:|---:|---:|---:|---:|---|---|")
    for v in order:
        c = costs[v]
        out.append(f"| {v} | {nodes[v]['kind']} | {layer[v]} | {c[0]:.0f} | {c[1]:.0f} | {c[2]} | {c[3]} | {c[4]} | "
                   f"{', '.join(sorted(nodes[v]['deps']))} |")
    out.append("\n## Cuts of cycles\n")
    for (a, b), why in CUTS.items():
        out.append(f"- {a} / {b}: {why}")
    out.append("\n## Dependency text the alias table did not map (reviewed by hand)\n")
    for rid in sorted(unmatched):
        out.append(f"- {rid}: " + " | ".join(unmatched[rid]))
    with open(f"{outdir}/graph.md", "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    with open(f"{outdir}/graph.tsv", "w", encoding="utf-8") as f:
        f.write("id\tkind\tlayer\tcpu_s\tserial_s\tpmax\tmem_gib\tsource\tinputs\n")
        for v in order:
            c = costs[v]
            f.write(f"{v}\t{nodes[v]['kind']}\t{layer[v]}\t{c[0]:.0f}\t{c[1]:.0f}\t{c[2]}\t{c[3]}\t{c[4]}\t"
                    f"{','.join(sorted(nodes[v]['deps']))}\n")
    print("\n".join(out[:12]))


if __name__ == "__main__":
    main()
