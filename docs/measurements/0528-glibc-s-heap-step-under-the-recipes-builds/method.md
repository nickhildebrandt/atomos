# 0528 -- the method: the harness as it ran

Each run went through `vm-run.sh` from the lane's worktree, the harness
handed over in the command and the work directory the block's own
`target/mallocpad` on the build VM:

```bash
VM_RUN_TIMEOUT=21000 vm-run.sh <worktree> -- bash -c "set -e; export MALLOCPAD_ARMS=<arms>; \
  W=\$PWD/target/mallocpad; mkdir -p \$W; <measure.py written to \$W>; \
  python3 \$W/measure.py prep \$W \$PWD; python3 \$W/measure.py run \$W \$PWD <loads>"
```

- first run (atomos-build18): loads `kernel:3,runtimes:3,glibc:3,zstd:5,expat:5,rust:3`,
  arms as `run` sets them (the runtimes' four, the others' `off` and `pad`);
  the runtimes' install then lacked `DESTDIR` and failed after the build
  (status 1 in `runs.tsv`: the build's times stand, its outputs were not
  compared), and the Rust manifest looked in a `deps` directory Cargo
  1.101 no longer makes (0 files compared); both mended for the second.
- second run (atomos-build12): `runtimes:5,rust:5,zstd:15,expat:15`.
- third run (atomos-build2): `rust:6,runtimes:4,zstd:10,kernel:2`, arms
  `off,pad,padmm`, stopped by `vm-stop.sh` once the kernel's first round
  had run (its second round of Rust is in `runs.tsv` without its `off`).
  Its two tries before ended in `prep`: the glibc snapshot's host answered
  with no archive, then the unpinned glibc 2.41 could not be fetched;
  neither source is a load of this run, and `prep` now goes on without
  them.

`analyse.py` prints each arm against `off` of the same round: the median
of the per-round differences and each round's.

## measure.py

```python
#!/usr/bin/env python3
"""mallocpad: glibc.malloc.top_pad against glibc's default under recipe builds.

A measurement instrument, never shipped. Usage on a build VM (through vm-run.sh):
  measure.py prep  <work> <block>          fetch, verify, unpack
  measure.py facts <work> <block>          versions, rustc's allocator, glibc's code
  measure.py run   <work> <block> <plan>   the rounds; <plan> is load:rounds,...
  measure.py one   <work> <block> <load> <arm> <round>   one build, inside its scope

Each build runs with the environment a recipe's programs get from the runner and the
hermetic sandbox (crates/atomos-recipe-runner/src/lib.rs `variables`,
crates/atomos-engine/src/sandbox/hermetic.rs `ENVIRONMENT`), the load's plan variables
(crates/atomos-base-line/tests/fixtures/plans), and nothing else; the arm `pad` adds
GLIBC_TUNABLES=glibc.malloc.top_pad=67108864. Processor time is the rusage of every
waited-for descendant; memory is the run's own cgroup (a systemd scope per run).
"""
import ctypes
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import threading
import time

PAD = "glibc.malloc.top_pad=67108864"
JOBS = "64"

SOURCES = {
    "llvm": ("https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-X64.tar.zst",
             "d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b"),
    "llvm-src": ("https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/llvm-project-23.1.8.src.tar.xz",
                 "3c29e3e3f31b01df916fabbbf3590bb1901e6e88f96daa1891f9722a33916433"),
    "linux": ("https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.10.tar.xz",
              "42d0e97a7573f377b98f372b69a71c4e7551c9694937917134f076d4961030a1"),
    "zstd": ("https://github.com/meta/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz",
             "2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8"),
    "expat": ("https://github.com/libexpat/libexpat/releases/download/R_2_11_0/expat-2.11.0.tar.xz",
              "61e7614b602201c28a189dafee78f5bceaee192bbde46a930752ff09cf5542fa"),
    # The recipe pins the content of a commit, not the snapshot's bytes: said, not held.
    "glibc": ("https://repo.or.cz/glibc.git/snapshot/21db70be62061aceded28ef1aa62606fde934463.tar.gz", None),
    "glibc-2.41": ("https://ftp.gnu.org/gnu/glibc/glibc-2.41.tar.xz", None),
}

HARDENED = ("-march=x86-64-v3 {o} -g -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fstack-clash-protection "
            "-fcf-protection=full -ftrivial-auto-var-init=zero -fstrict-flex-arrays=3 "
            "-ffunction-sections -fdata-sections")
LINKED = "-Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -Wl,--gc-sections"


def sh(cmd, **kw):
    print("+", cmd if isinstance(cmd, str) else " ".join(cmd), flush=True)
    return subprocess.run(cmd, shell=isinstance(cmd, str), check=True, **kw)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(work):
    dl = os.path.join(work, "dl")
    os.makedirs(dl, exist_ok=True)
    for name, (url, want) in SOURCES.items():
        path = os.path.join(dl, os.path.basename(url))
        if not os.path.exists(path):
            try:
                sh(["curl", "-fsSL", "--retry", "5", "--retry-all-errors", "-o", path + ".part", url])
            except subprocess.CalledProcessError:
                if want is not None:
                    raise
                # An unpinned source read only for its code (glibc's): said and left.
                print(f"source {name}: not fetched", flush=True)
                continue
            os.rename(path + ".part", path)
        got = sha256(path)
        print(f"source {name} {os.path.basename(url)} sha256 {got} {'held' if want == got else ('UNPINNED' if want is None else 'MISMATCH')}", flush=True)
        if want is not None and want != got:
            os.remove(path)
            sys.exit(f"{name}: sha256 mismatch")


def prep(work, block):
    fetch(work)
    dl = os.path.join(work, "dl")
    if not os.path.isdir(os.path.join(work, "llvm", "bin")):
        os.makedirs(os.path.join(work, "llvm"), exist_ok=True)
        sh(f"zstd -d --long=31 -c {dl}/LLVM-23.1.8-Linux-X64.tar.zst | tar -x -C {work}/llvm --strip-components=1")
    if not os.path.isdir(os.path.join(work, "llvm-src", "runtimes")):
        os.makedirs(os.path.join(work, "llvm-src"), exist_ok=True)
        sh(f"tar -xJf {dl}/llvm-project-23.1.8.src.tar.xz -C {work}/llvm-src --strip-components=1")
    if not os.path.exists(os.path.join(dl, "linux-7.3.10.tar")):
        sh(f"xz -dk -T0 {dl}/linux-7.3.10.tar.xz")
    for name, tarball in (("glibc-src", "21db70be62061aceded28ef1aa62606fde934463.tar.gz"),
                          ("glibc-2.41", "glibc-2.41.tar.xz")):
        if not os.path.exists(f"{dl}/{tarball}"):
            continue
        if not os.path.isdir(os.path.join(work, name, "malloc")):
            os.makedirs(os.path.join(work, name), exist_ok=True)
            try:
                sh(f"tar -xf {dl}/{tarball} -C {work}/{name} --strip-components=1")
            except subprocess.CalledProcessError:
                # An unpinned download that is no archive (a host's refusal page):
                # said, removed, and the glibc load not run from it.
                print(f"source {name}: {tarball} is no archive; removed", flush=True)
                os.remove(f"{dl}/{tarball}")
    # The kernel's configuration as the plan writes it: Debian's, then the line's lines.
    plans = os.path.join(block, "crates/atomos-base-line/tests/fixtures/plans/plans.txt")
    lines, taking = [], False
    with open(plans) as f:
        for line in f:
            if line.startswith("write /source/.config:"):
                taking = True
                continue
            if taking:
                if line.startswith("    "):
                    lines.append(line[4:])
                else:
                    break
    debian = os.path.join(block, "crates/atomos-base-line/data/configurations/debian-6.12.122-1-amd64.config")
    with open(os.path.join(work, "kernel.config"), "w") as out:
        out.write(open(debian).read())
        out.writelines(lines)
    print(f"kernel configuration: Debian's and {len(lines)} lines of the line's", flush=True)
    cert = os.path.join(work, "atomos-release-modules.pem")
    if not os.path.exists(cert):
        sh(["openssl", "req", "-x509", "-newkey", "rsa:4096", "-nodes", "-days", "3650", "-subj", "/CN=mallocpad",
            "-keyout", os.path.join(work, "throwaway.key"), "-out", cert])
    os.makedirs(os.path.join(work, "home"), exist_ok=True)
    os.makedirs(os.path.join(work, "tmp"), exist_ok=True)


def facts(work, block):
    sh("uname -r; nproc; free -g | head -2; cat /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/transparent_hugepage/defrag")
    sh(f"{work}/llvm/bin/clang --version | head -1; gcc --version | head -1; ldd --version | head -1; make --version | head -1; cmake --version | head -1; pahole --version")
    # rustc's allocator: the official build overrides malloc in its executable (jemalloc,
    # unprefixed), so LLVM inside rustc allocates through it too.
    sh("t=$(rustc --print sysroot); echo $t; for f in $t/bin/rustc $t/bin/cargo $t/lib/librustc_driver-*.so; do "
       "printf '%s: malloc ' $f; nm -D --defined-only $f 2>/dev/null | awk '$3==\"malloc\"||$3==\"free\"{printf \"%s=%s \", $3, $2}'; "
       "printf 'jemalloc-strings=%s\\n' $(strings -a $f | grep -c -i jemalloc); done")
    sh(f"lld=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld; ls -l $lld; nm -D --defined-only $lld 2>/dev/null | grep -c ' malloc$' || true")
    for name in ("glibc-src", "glibc-2.41"):
        sh(f"cd {work}/{name} && grep -n -A8 '^do_set_top_pad' malloc/malloc.c; grep -n 'no_dyn_threshold' malloc/malloc.c; "
           f"grep -n -B2 -A12 'top_pad' malloc/arena.c | head -60; grep -n -A12 '^systrim' malloc/malloc.c | head -30; "
           f"grep -n 'mp_.top_pad' malloc/malloc.c")


def environment(work, load, arm):
    env = {
        # The runner's facility variables (atomos-recipe-runner `variables`), the
        # tools' places as this VM has them.
        "PATH": f"{work}/llvm/bin:/usr/bin:/bin",
        "HOME": f"{work}/home",
        "MAKEFLAGS": f"-j{JOBS}",
        "CARGO_BUILD_JOBS": JOBS,
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        # The sandbox's (hermetic `ENVIRONMENT`, action `fixed`).
        "LANG": "C.UTF-8",
        "LOGNAME": "root",
        "PERL_HASH_SEED": "0",
        "PERL_PERTURB_KEYS": "0",
        "PYTHONHASHSEED": "0",
        "SHELL": "/bin/sh",
        "TMPDIR": f"{work}/tmp",
        "USER": "root",
        "PKG_CONFIG_LIBDIR": "",
    }
    if load == "kernel":
        env.update({"SOURCE_DATE_EPOCH": "1797684761", "KCFLAGS": "-march=x86-64-v3",
                    "KBUILD_BUILD_TIMESTAMP": "2026-12-19T12:52:41Z", "KBUILD_BUILD_USER": "atomos",
                    "KBUILD_BUILD_HOST": "atomos"})
    elif load == "runtimes":
        flags = HARDENED.format(o="")
        env.update({"SOURCE_DATE_EPOCH": "1797335171", "CC": "clang", "CXX": "clang++", "CFLAGS": flags,
                    "CXXFLAGS": flags, "ASMFLAGS": flags, "LDFLAGS": LINKED + " -fuse-ld=lld",
                    "DESTDIR": f"{work}/b/runtimes/destination"})
    elif load == "glibc":
        flags = "-march=x86-64-v3 -O2 -g -fstack-clash-protection -fcf-protection=full -ffunction-sections -fdata-sections"
        env.update({"SOURCE_DATE_EPOCH": "1797871187", "CFLAGS": flags, "CXXFLAGS": flags, "LDFLAGS": ""})
    elif load == "zstd":
        flags = HARDENED.format(o="-O3")
        env.update({"SOURCE_DATE_EPOCH": "1795475515", "CC": "clang", "CXX": "clang++", "CFLAGS": flags,
                    "CXXFLAGS": flags, "LDFLAGS": LINKED, "LC_ALL": "C"})
    elif load == "expat":
        flags = HARDENED.format(o="-O2")
        env.update({"SOURCE_DATE_EPOCH": "1795456668", "CC": "clang", "CXX": "clang++", "CFLAGS": flags,
                    "CXXFLAGS": flags, "LDFLAGS": LINKED})
    elif load == "rust":
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True,
                                 check=True).stdout.strip()
        real = os.path.expanduser("~")
        env.update({"PATH": f"{sysroot}/bin:/usr/bin:/bin", "CARGO_HOME": f"{real}/.cargo",
                    "CARGO_TARGET_DIR": f"{work}/rust/target", "SOURCE_DATE_EPOCH": "1797684761"})
        del env["PKG_CONFIG_LIBDIR"]
    if arm.startswith("padmm"):
        # The pad, and the mmap threshold held where glibc's dynamic threshold
        # stops rising (DEFAULT_MMAP_THRESHOLD_MAX, 32 MiB on 64 bits), which
        # setting the pad alone holds at its start, 128 KiB.
        env["GLIBC_TUNABLES"] = PAD + ":glibc.malloc.mmap_threshold=33554432"
    elif arm.startswith("pad"):
        env["GLIBC_TUNABLES"] = PAD
    return env


def trees(work, block, load, lay=True):
    """The load's tree, laid afresh where `lay`; return (output directory, commands)."""
    base = os.path.join(work, "b", load)
    if lay:
        if os.path.exists(base):
            shutil.rmtree(base)
        os.makedirs(base)
    dest = os.path.join(base, "destination")
    dl = os.path.join(work, "dl")
    if load == "kernel":
        src = os.path.join(base, "source")
        if lay:
            os.makedirs(src)
            sh(["tar", "-xf", f"{dl}/linux-7.3.10.tar", "-C", src, "--strip-components=1"])
            shutil.copy(os.path.join(work, "kernel.config"), os.path.join(src, ".config"))
            shutil.copy(os.path.join(work, "atomos-release-modules.pem"), os.path.join(src, "certs"))
        cmds = [(src, ["make", "ARCH=x86_64", "LLVM=1", "olddefconfig"]),
                (src, ["make", "ARCH=x86_64", "LLVM=1"])]
        return src, cmds
    if load == "runtimes":
        build = os.path.join(base, "build")
        cmake = ["cmake", "-S", f"{work}/llvm-src/runtimes", "-B", build, "-DCMAKE_INSTALL_PREFIX=/usr",
                 "-DCMAKE_INSTALL_LIBDIR=/usr/lib", "-DCMAKE_BUILD_TYPE=Release",
                 "-DCMAKE_C_COMPILER_TARGET=x86_64-pc-linux-gnu", "-DCMAKE_CXX_COMPILER_TARGET=x86_64-pc-linux-gnu",
                 "-DCMAKE_ASM_COMPILER_TARGET=x86_64-pc-linux-gnu", "-DLLVM_INCLUDE_TESTS=OFF",
                 "-DLLVM_ENABLE_RUNTIMES=compiler-rt;libunwind;libcxx;libcxxabi",
                 "-DCOMPILER_RT_BUILD_BUILTINS=ON", "-DCOMPILER_RT_BUILD_CRT=ON",
                 "-DCOMPILER_RT_BUILD_SANITIZERS=OFF", "-DCOMPILER_RT_BUILD_XRAY=OFF",
                 "-DCOMPILER_RT_BUILD_LIBFUZZER=OFF", "-DCOMPILER_RT_BUILD_PROFILE=OFF",
                 "-DCOMPILER_RT_BUILD_CTX_PROFILE=OFF", "-DCOMPILER_RT_BUILD_MEMPROF=OFF",
                 "-DCOMPILER_RT_BUILD_ORC=OFF", "-DCOMPILER_RT_BUILD_GWP_ASAN=OFF",
                 "-DCOMPILER_RT_DEFAULT_TARGET_ONLY=ON", "-DLIBUNWIND_ENABLE_CET=ON",
                 "-DLIBCXXABI_USE_LLVM_UNWINDER=OFF", "-DLIBCXX_ENABLE_STATIC_ABI_LIBRARY=ON",
                 "-DLIBCXXABI_ENABLE_SHARED=OFF", "-DLIBCXXABI_INSTALL_STATIC_LIBRARY=OFF",
                 "-DLIBCXX_ENABLE_STATIC=OFF", "-DLIBCXX_INSTALL_MODULES=OFF",
                 "-DLIBCXX_INCLUDE_BENCHMARKS=OFF", "-DLIBCXX_HARDENING_MODE=extensive"]
        cmds = [(base, cmake), (base, ["cmake", "--build", build]),
                (base, ["cmake", "--install", build])]
        return dest, cmds
    if load == "glibc":
        build = os.path.join(base, "build")
        if lay:
            os.makedirs(build)
        cmds = [(build, [f"{work}/glibc-src/configure", "--prefix=/usr", "--libdir=/usr/lib", "--sysconfdir=/etc",
                         "--localstatedir=/var", "--runstatedir=/run", "--enable-option-checking=fatal",
                         "--enable-kernel=6.12", "--enable-stack-protector=strong", "--enable-bind-now",
                         "--enable-fortify-source", "--enable-cet", "--with-rtld-early-cflags=-march=x86-64",
                         "--disable-nscd", "--disable-build-nscd", "--disable-timezone-tools", "--without-selinux",
                         "libc_cv_slibdir=/usr/lib", "libc_cv_rtlddir=/usr/lib", "CC=gcc", "CXX=g++",
                         "BUILD_CC=gcc"]),
                (build, ["make"]), (build, ["make", "install", f"DESTDIR={dest}"])]
        return dest, cmds
    if load in ("zstd", "expat"):
        src = os.path.join(base, "source")
        tarball = "zstd-1.6.0.tar.gz" if load == "zstd" else "expat-2.11.0.tar.xz"
        if lay:
            os.makedirs(src)
            sh(["tar", "-xf", f"{dl}/{tarball}", "-C", src, "--strip-components=1"])
        if load == "zstd":
            sw = ["CC=clang", "CXX=clang++", "PREFIX=/usr", "LIBDIR=/usr/lib", "ZSTD_LEGACY_SUPPORT=0",
                  "ZSTD_LIB_DEPRECATED=0", "ZSTD_LIB_COMPRESSION=1", "ZSTD_LIB_DECOMPRESSION=1",
                  "ZSTD_LIB_DICTBUILDER=1"]
            cmds = [(src, ["make", "--directory=lib", "libzstd-release", "libzstd.pc"] + sw),
                    (src, ["make", "--directory=lib", "install-shared", "install-includes", "install-pc"] + sw
                     + [f"DESTDIR={dest}"])]
        else:
            cmds = [(src, ["./configure", "--prefix=/usr", "--libdir=/usr/lib", "--sysconfdir=/etc",
                           "--localstatedir=/var", "--runstatedir=/run", "--enable-option-checking=fatal",
                           "--without-xmlwf", "--without-examples", "--without-tests", "--without-docbook",
                           "--with-arc4random-buf", "--without-arc4random", "--without-getentropy",
                           "--without-getrandom", "--without-sys-getrandom", "--without-dev-urandom",
                           "--disable-static"]),
                    (src, ["make"]), (src, ["make", "install", f"DESTDIR={dest}"])]
        return dest, cmds
    if load == "rust":
        target = os.path.join(work, "rust", "target")
        if lay and os.path.exists(target):
            shutil.rmtree(target)
        cmds = [(block, ["cargo", "build", "--release", "--locked", "--offline", "-p", "atomos-engine"])]
        return os.path.join(target, "release"), cmds
    raise SystemExit(f"no load {load}")


def own_cgroup():
    with open("/proc/self/cgroup") as f:
        for line in f:
            if line.startswith("0::"):
                return "/sys/fs/cgroup" + line[3:].strip()
    return None


def stat_of(cg):
    out = {}
    with open(os.path.join(cg, "memory.stat")) as f:
        for line in f:
            key, value = line.split()
            if key in ("anon", "file", "shmem"):
                out[key] = int(value)
    return out


def busy():
    with open("/proc/stat") as f:
        parts = f.readline().split()[1:]
    values = list(map(int, parts))
    # user nice system idle iowait irq softirq steal
    return (values[0] + values[1] + values[2] + values[5] + values[6]) / os.sysconf("SC_CLK_TCK")


def one(work, block, load, arm, rnd):
    out_dir, cmds = trees_cached[load]
    env = environment(work, load, arm)
    cg = own_cgroup()
    peaks = {"anon": 0, "anon_shmem": 0, "current": 0}
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            try:
                s = stat_of(cg)
                peaks["anon"] = max(peaks["anon"], s["anon"])
                peaks["anon_shmem"] = max(peaks["anon_shmem"], s["anon"] + s["shmem"])
                with open(os.path.join(cg, "memory.current")) as f:
                    peaks["current"] = max(peaks["current"], int(f.read()))
            except OSError:
                pass
            stop.wait(0.2)

    thread = threading.Thread(target=sample, daemon=True)
    thread.start()

    def no_thp():
        # PR_SET_THP_DISABLE: no transparent huge pages for this process tree, as on a
        # host whose THP is `never` (the VMs run `always`).
        ctypes.CDLL(None, use_errno=True).prctl(41, 1, 0, 0, 0)

    log = open(os.path.join(work, "logs", f"{load}-{arm}-{rnd}.log"), "w")
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    b0, t0 = busy(), time.monotonic()
    status = 0
    for cwd, cmd in cmds:
        ran = subprocess.run(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, timeout=7200,
                             preexec_fn=no_thp if arm.endswith("nothp") else None)
        if ran.returncode != 0:
            status = ran.returncode
            break
    wall = time.monotonic() - t0
    b1 = busy()
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    stop.set()
    thread.join()
    with open(os.path.join(cg, "memory.peak")) as f:
        peak = int(f.read())
    user, system = r1.ru_utime - r0.ru_utime, r1.ru_stime - r0.ru_stime
    others = max(0.0, (b1 - b0) - (user + system)) / (wall * os.cpu_count())
    row = dict(load=load, arm=arm, round=rnd, status=status, user=round(user, 2), system=round(system, 2),
               cpu=round(user + system, 2), wall=round(wall, 2), maxrss_mib=round(r1.ru_maxrss / 1024, 1),
               peak_mib=round(peak / 2**20), anon_mib=round(peaks["anon"] / 2**20),
               anon_shmem_mib=round(peaks["anon_shmem"] / 2**20), current_mib=round(peaks["current"] / 2**20),
               others=round(others, 3), minflt=r1.ru_minflt - r0.ru_minflt, majflt=r1.ru_majflt - r0.ru_majflt,
               nvcsw=r1.ru_nvcsw - r0.ru_nvcsw, nivcsw=r1.ru_nivcsw - r0.ru_nivcsw)
    print("ROW " + json.dumps(row), flush=True)
    return status


trees_cached = {}


def manifest(work, load, arm, rnd, out_dir):
    """The SHA-256 of every output file, by its path below the output directory."""
    rows = []
    if load == "kernel":
        names = []
        for top, _, files in os.walk(out_dir):
            for name in files:
                path = os.path.join(top, name)
                rel = os.path.relpath(path, out_dir)
                if name.endswith(".ko") or rel in ("vmlinux", "System.map", "arch/x86/boot/bzImage", ".config"):
                    names.append(rel)
    elif load == "rust":
        names = []
        for top, _, files in os.walk(out_dir):
            for name in files:
                if name.endswith((".rlib", ".rmeta", ".so")):
                    names.append(os.path.relpath(os.path.join(top, name), out_dir))
    else:
        names = []
        for top, _, files in os.walk(out_dir):
            for name in files:
                path = os.path.join(top, name)
                if not os.path.islink(path):
                    names.append(os.path.relpath(path, out_dir))
    for rel in sorted(names):
        rows.append(f"{sha256(os.path.join(out_dir, rel))}  {rel}")
    path = os.path.join(work, "manifests", f"{load}-{arm}-{rnd}.sha256")
    with open(path, "w") as f:
        f.write("\n".join(rows) + "\n")
    return path, len(rows)


def compare(a, b):
    la = dict(reversed(line.split("  ", 1)) for line in open(a).read().split("\n") if line)
    lb = dict(reversed(line.split("  ", 1)) for line in open(b).read().split("\n") if line)
    differ = sorted(k for k in la.keys() & lb.keys() if la[k] != lb[k])
    only = sorted(la.keys() ^ lb.keys())
    return len(la), differ, only


def run(work, block, plan):
    os.makedirs(os.path.join(work, "logs"), exist_ok=True)
    os.makedirs(os.path.join(work, "manifests"), exist_ok=True)
    loads = [(item.split(":")[0], int(item.split(":")[1])) for item in plan.split(",")]
    arms_of = {"runtimes": ["off", "pad", "off-nothp", "pad-nothp"]}
    if os.environ.get("MALLOCPAD_ARMS"):
        arms_of = {load: os.environ["MALLOCPAD_ARMS"].split(",") for load, _ in loads}
    most = max(r for _, r in loads)
    for rnd in range(1, most + 1):
        for load, rounds in loads:
            if rnd > rounds:
                continue
            arms = arms_of.get(load, ["off", "pad"])
            if rnd % 2 == 0:
                arms = list(reversed(arms))
            for arm in arms:
                out_dir, _ = trees(work, block, load)
                started = time.strftime("%H:%M:%S")
                rc = subprocess.run(["systemd-run", "--user", "--scope", "--quiet", "--slice-inherit",
                                     "-p", "MemoryAccounting=yes", "--", sys.executable, os.path.abspath(__file__),
                                     "one", work, block, load, arm, str(rnd)]).returncode
                print(f"RAN {load} {arm} {rnd} from {started} to {time.strftime('%H:%M:%S')} exit {rc}", flush=True)
                if rc == 0:
                    path, count = manifest(work, load, arm, rnd, out_dir)
                    print(f"MANIFEST {load} {arm} {rnd} files {count}", flush=True)
                else:
                    subprocess.run(["tail", "-40", os.path.join(work, "logs", f"{load}-{arm}-{rnd}.log")])
            # Outputs: each arm against `off` of the round, and `off` against round 1's.
            base = os.path.join(work, "manifests", f"{load}-off-{rnd}.sha256")
            for arm in arms:
                other = os.path.join(work, "manifests", f"{load}-{arm}-{rnd}.sha256")
                pairs = [(f"{arm}-{rnd} vs off-{rnd}", other, base)] if arm != "off" else []
                if arm == "off" and rnd > 1:
                    pairs.append((f"off-{rnd} vs off-1", base, os.path.join(work, "manifests", f"{load}-off-1.sha256")))
                for name, a, b in pairs:
                    if os.path.exists(a) and os.path.exists(b):
                        count, differ, only = compare(a, b)
                        print(f"SAME {load} {name}: {count} files, {len(differ)} differ, {len(only)} in one only"
                              + (f"; differ: {differ[:20]}" if differ else "") + (f"; only: {only[:10]}" if only else ""),
                              flush=True)
        # Free the trees of the round.
        shutil.rmtree(os.path.join(work, "b"), ignore_errors=True)


def main():
    what, work, block = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(work, exist_ok=True)
    if what == "prep":
        prep(work, block)
    elif what == "facts":
        facts(work, block)
    elif what == "run":
        run(work, block, sys.argv[4])
    elif what == "one":
        load, arm, rnd = sys.argv[4], sys.argv[5], sys.argv[6]
        trees_cached[load] = trees(work, block, load, lay=False)
        sys.exit(one(work, block, load, arm, rnd))


if __name__ == "__main__":
    main()
```

## analyse.py

```python
#!/usr/bin/env python3
"""Paired figures of mallocpad's runs: each arm against `off` of the same round."""
import json, statistics, sys
rows = []
for run, path in enumerate(sys.argv[1:], 1):
    for line in open(path, errors="replace"):
        if line.startswith("ROW "):
            row = json.loads(line[4:])
            row["round"] = run * 100 + int(row["round"])
            rows.append(row)
by = {(r["load"], r["arm"], r["round"]): r for r in rows}
loads = sorted({r["load"] for r in rows}, key=lambda l: ["kernel","runtimes","glibc","zstd","expat","rust"].index(l))
def pct(a, b): return 100.0 * (a - b) / b
for load in loads:
    arms = sorted({a for (l, a, _) in by if l == load})
    rounds = sorted({n for (l, _, n) in by if l == load})
    base = {n: by[(load, "off", n)] for n in rounds if (load, "off", n) in by}
    print(f"== {load}: rounds {rounds}")
    o = list(base.values())
    print(f"  off: cpu median {statistics.median(r['cpu'] for r in o):.1f} s (user {statistics.median(r['user'] for r in o):.1f}, system {statistics.median(r['system'] for r in o):.1f}), wall {statistics.median(r['wall'] for r in o):.1f} s, others {[r['others'] for r in o]}, status {[r['status'] for r in o]}")
    print(f"       cpu runs {[r['cpu'] for r in o]}; anon peak MiB {[r['anon_mib'] for r in o]}; memory.peak MiB {[r['peak_mib'] for r in o]}; maxrss MiB {[r['maxrss_mib'] for r in o]}; minflt {[r['minflt'] for r in o]}")
    for arm in arms:
        if arm == "off":
            continue
        pairs = [(by[(load, arm, n)], base[n]) for n in rounds if (load, arm, n) in by and n in base]
        ref = "off"
        if arm == "pad-nothp":
            pairs = [(by[(load, arm, n)], by[(load, "off-nothp", n)]) for n in rounds if (load, arm, n) in by and (load, "off-nothp", n) in by]
            ref = "off-nothp"
        if not pairs:
            continue
        exact = lambda k: [pct(a[k], b[k]) for a, b in pairs]
        f = lambda k: [round(x, 1) for x in exact(k)]
        med = lambda k: statistics.median(exact(k))
        print(f"  {arm} vs {ref}: cpu {med('cpu'):+.1f} % {f('cpu')}; user {med('user'):+.1f} %; system {med('system'):+.1f} % {f('system')}; wall {med('wall'):+.1f} %; minflt {med('minflt'):+.1f} %")
        print(f"       anon peak {f('anon_mib')} %; memory.peak {f('peak_mib')} %; maxrss {f('maxrss_mib')} %; anon MiB {[a['anon_mib'] for a, _ in pairs]} vs {[b['anon_mib'] for _, b in pairs]}; others {[a['others'] for a, _ in pairs]}")
```

## The fourth run: through the sandbox

The line's own path (review mallocpad-review.md, finding 1): each build a
recipe's plan carried out by `Sandbox::realise` on a Debian environment
laid by `atomos_engine::environment::laid`, by a test program of
`atomos-modules` (`realise.rs`, built on the VM alone in place of
`tests/environment_laid.rs`, whose `network` feature and dependencies it
takes, and put back after the build), driven by `realise.sh` through
`vm-run.sh`, with the arguments `5 2` (five rounds of zstd, two of the
kernel). Its tries: the first, the harness handed over in the command,
was too long for ssh's argument list (now handed as files of the tree,
removed once synced); in the second zstd's link found no linker, for the
line's environment list names none (the toolchain's binutils is the
line's linker): Debian's `binutils` laid beside it. The third, on
atomos-build17, ran zstd's five rounds, which stand, and built the
kernel, whose plan's `depmod` then could not be started: Debian keeps it
in `/usr/sbin`, which the runner's `PATH` does not name. The fourth, on
atomos-build14, as below: a link `/usr/bin/depmod` laid in the
environment's tree, and a round's times written whether its build
succeeded or not. `realise-harness run` reads the descendants' processor time
and minor faults from `/proc/self/stat` around the one `realise` and the
machine's `thp_fault_*` counters from `/proc/vmstat`, and writes every
output's digest; the two arms of a round run at once, each its own
process and sandbox, so that the machine's load falls on both alike, and
the counters of `/proc/vmstat`, the machine's, are the pair's together.

### realise.sh

```bash
#!/bin/bash
# The mallocpad measurement through Sandbox::realise, via vm-run.sh, detached
# as a user unit here. Usage: realise.sh <log> <zstd rounds> <linux rounds>
cd <the block directory> || exit 2
T=<the harness directory>
mkdir -p mallocpad-scratch && cp $T/measure.py $T/realise.rs mallocpad-scratch/
VM_RUN_TIMEOUT=21000 timeout 21600 vm-run.sh <the block directory> -- bash -c "
set -euo pipefail
B=\$PWD; W=\$B/target/mallocpad; mkdir -p \$W
cp mallocpad-scratch/measure.py \$W/measure.py; cp mallocpad-scratch/realise.rs \$W/realise.rs
python3 \$W/measure.py prep \$W \$B
uname -r; nproc; free -g | head -2; cat /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/transparent_hugepage/defrag
F=crates/atomos-modules/tests/environment_laid.rs
cp \$F \$W/environment_laid.rs.orig
cp \$W/realise.rs \$F
cargo run --locked --quiet --profile tooling --package atomos-xtask -- setup --for compile
set +e
cargo test -p atomos-modules --features network --test environment_laid --no-run --locked --message-format=json > \$W/build.json
built=\$?
set -e
cp \$W/environment_laid.rs.orig \$F
[ \$built = 0 ] || { python3 -c 'import sys,json
for l in open(sys.argv[1]):
    m=json.loads(l)
    if m.get(\"reason\")==\"compiler-message\" and m[\"message\"][\"level\"]==\"error\": print(m[\"message\"][\"rendered\"])' \$W/build.json; exit 3; }
exe=\$(python3 -c 'import sys,json
for l in open(sys.argv[1]):
    m=json.loads(l)
    if m.get(\"reason\")==\"compiler-artifact\" and m.get(\"executable\") and \"environment_laid\" in m[\"executable\"]: print(m[\"executable\"])' \$W/build.json | tail -1)
echo harness \$exe
cp \$exe \$W/realise-harness
\$W/realise-harness lay \$W
for r in \$(seq 1 $2); do
  \$W/realise-harness run \$W zstd off \$r > \$W/zstd-off-\$r.log 2>&1 & a=\$!
  \$W/realise-harness run \$W zstd pad \$r > \$W/zstd-pad-\$r.log 2>&1 & b=\$!
  ra=0; wait \$a || ra=\$?; rb=0; wait \$b || rb=\$?
  cat \$W/zstd-off-\$r.log \$W/zstd-pad-\$r.log | tail -n 20
  [ \$ra = 0 ] && [ \$rb = 0 ] || exit 4
done
for r in \$(seq 1 $3); do
  \$W/realise-harness run \$W linux off \$r > \$W/linux-off-\$r.log 2>&1 & a=\$!
  \$W/realise-harness run \$W linux pad \$r > \$W/linux-pad-\$r.log 2>&1 & b=\$!
  ra=0; wait \$a || ra=\$?; rb=0; wait \$b || rb=\$?
  cat \$W/linux-off-\$r.log \$W/linux-pad-\$r.log | tail -n 20
  [ \$ra = 0 ] && [ \$rb = 0 ] || exit 5
done
cd \$W/out && for f in *.manifest; do echo \"\$f \$(sha256sum < \$f | cut -c1-16) \$(wc -l < \$f)\"; done
for load in zstd linux; do
  first=\$(ls \$load-*.manifest | head -1)
  for f in \$load-*.manifest; do cmp -s \$first \$f && echo \"same \$f\" || { echo \"DIFFERS \$f\"; diff \$first \$f | head -20; }; done
done
" > "$1" 2>&1
echo "exit $?" >> "$1"
```

### realise.rs

```rust
// SPDX-License-Identifier: Apache-2.0

//! Scratch measurement (mallocpad fix round 1, not committed): a recipe's
//! plan carried out by `Sandbox::realise` -- the line's own path -- on a
//! Debian environment laid by `environment::laid`, the official LLVM laid
//! at /opt/llvm, once without and once with glibc's heap step, the
//! descendants' processor time and faults read from /proc/self/stat and
//! the machine's transparent huge page counters from /proc/vmstat around
//! each build, every output's digest written down.
//!
//! Usage: `<exe> lay <work>` lays the environment into `<work>/store`;
//! `<exe> run <work> <load> <arm> <round>`, `load` linux or zstd, `arm` off
//! or pad. Built in place of `environment_laid.rs` on the VM alone.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use atomos_engine::environment::{self, Environment, Means, Wanted};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::sandbox::{Access, Laid, Realisation, Release, Sandbox};
use atomos_engine::store::Cache;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_recipe::value::Sha256;

mod common;

const SENTINEL: &str = "__sandbox";

const ROOM: atomos_modulekit::room::Room = atomos_modulekit::room::Room::large(
    2048,
    262_144,
    "Debian's root laid by dpkg in one run, as an environment is laid",
);

const PAD: &str = "glibc.malloc.top_pad=67108864";

/// The line's grant of jobs to one node (`atomos_engine::line::GRANT`).
const JOBS: u32 = 8;

/// What the kernel's and zstd's builds need beyond the line's environment
/// list: the kernel's own tools and libraries, as Debian names them.
const KERNEL_TOOLS: [&str; 10] = [
    "binutils",
    "bc", "flex", "libelf-dev", "libssl-dev", "cpio", "kmod", "dwarves", "zstd", "rsync",
];

fn names() -> Vec<String> {
    let toolchain = atomos_base_line::toolchain().expect("the toolchain");
    let mut names: Vec<String> = (toolchain.environment.packages.iter())
        .map(ToString::to_string)
        .collect();
    names.extend(KERNEL_TOOLS.iter().map(|name| (*name).to_owned()));
    names.sort();
    names.dedup();
    names
}

fn laid(work: &Path) -> Environment {
    let at = work.join("store");
    std::fs::create_dir_all(&at).expect("a place");
    let registry = atomos_modules::registry().expect("the standard library");
    let cache = Cache::at(&at).expect("a store");
    let sandbox = Sandbox::with_helper(
        work.join("lay-sandbox"),
        work.join("lay-packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox");
    let names = names();
    let locking = Locking {
        lock: Lock::default(),
        image: "environment".to_owned(),
        mode: Mode::Kept,
    };
    environment::laid(
        &Wanted {
            variant: Variant::Essential,
            names: &names,
            locking: &locking,
        },
        &Means {
            registry: &registry,
            cache: &cache,
            sandbox: &sandbox,
            download: &common::debian::downloaded,
            mirrors: &atomos_engine::mirror::Mirrors::network(),
            packages: &atomos_oci::fetch::Fetcher::default(),
            lay: &atomos_modules::apt::lay_environment,
            room: ROOM,
        },
        &atomos_engine::progress::Silent,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The official LLVM unpacked at `at`, as a tree: its programs, its shared
/// libraries and its resource directory -- not its static libraries or
/// its headers, which no build here reads.
fn llvm(at: &Path) -> Rootfs {
    let mut tree = Rootfs::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(relative) = stack.pop() {
        let here = at.join(&relative);
        for entry in std::fs::read_dir(&here).expect("a directory") {
            let entry = entry.expect("an entry");
            let name = relative.join(entry.file_name());
            let shown = name.display().to_string();
            let path = format!("/{shown}");
            let kept = shown == "bin"
                || shown.starts_with("bin/")
                || shown == "lib"
                || shown.starts_with("lib/clang")
                || (shown.starts_with("lib/") && !shown.ends_with(".a") && !shown.starts_with("lib/cmake"));
            if !kept {
                continue;
            }
            let meta = std::fs::symlink_metadata(at.join(&name)).expect("its metadata");
            let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777;
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(at.join(&name)).expect("its target");
                tree.put(&path, Entry::symlink(target.display().to_string()))
                    .expect("a link");
            } else if meta.is_dir() {
                tree.put(&path, Entry::directory(mode)).expect("a directory");
                stack.push(name);
            } else {
                let bytes = std::fs::read(at.join(&name)).expect("its bytes");
                tree.put(&path, Entry::file(bytes, mode)).expect("a file");
            }
        }
    }
    tree
}

/// The descendants' user and system time in clock ticks and their minor
/// faults, as /proc/self/stat says them (fields 16, 17 and 11).
fn children() -> (u64, u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("the process's stat");
    let after = &stat[stat.rfind(')').expect("the name's end") + 2..];
    let fields: Vec<u64> = after
        .split_whitespace()
        .map(|field| field.parse().unwrap_or(0))
        .collect();
    // After the name: field 3 is index 0.
    (fields[16 - 3], fields[17 - 3], fields[11 - 3])
}

fn vmstat() -> BTreeMap<String, u64> {
    std::fs::read_to_string("/proc/vmstat")
        .expect("vmstat")
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(' ')?;
            name.starts_with("thp_fault")
                .then(|| (name.to_owned(), value.parse().unwrap_or(0)))
        })
        .collect()
}

fn manifest(tree: &Rootfs, out: &mut Vec<u8>) {
    for (path, entry) in tree.entries() {
        let what = match &entry.content {
            Content::Directory => "directory".to_owned(),
            Content::File(bytes) => Sha256::of(bytes).to_string(),
            Content::Symlink(target) => format!("-> {target}"),
            Content::HardLink(target) => format!("=> {target}"),
        };
        writeln!(out, "{path} {:o} {what}", entry.mode).expect("written");
    }
}

fn run(work: &Path, load: &str, arm: &str, round: &str) {
    let mut environment = laid(work);
    // The kernel's plan runs `depmod`, which Debian keeps in /usr/sbin, off
    // the runner's PATH: a link beside the other programs, for this
    // measurement alone.
    let root = &mut environment.root;
    if root.exists("/usr/sbin/depmod") && !root.exists("/usr/bin/depmod") {
        root.put("/usr/bin/depmod", Entry::symlink("../sbin/depmod"))
            .expect("a link");
    }
    let llvm = llvm(&work.join("llvm"));
    let recipes = atomos_base_line::recipes().expect("the recipes");
    let recipe = recipes
        .iter()
        .find(|recipe| recipe.name.as_str() == load)
        .expect("the recipe");
    let mut plan = atomos_recipe::plan::plan(recipe, &atomos_base_line::BASE);
    plan.environment.retain(|(name, _)| name != "GLIBC_TUNABLES");
    if arm == "pad" {
        plan.environment.push(("GLIBC_TUNABLES".to_owned(), PAD.to_owned()));
    }
    let file = recipe.source.url.file().to_owned();
    let release = std::fs::read(work.join("dl").join(&file)).expect("the release");
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-base-line/data");
    let configuration = atomos_base_line::configuration(&data, recipe).expect("its configuration");
    let pem = std::fs::read(work.join("atomos-release-modules.pem")).expect("a certificate");
    let mut handed: Vec<(String, Vec<u8>)> = Vec::new();
    let mut certificate = None;
    if let Some(configuration) = configuration {
        handed.push((Sha256::of(&configuration).to_string(), configuration));
        let sha256 = Sha256::of(&pem);
        handed.push((sha256.to_string(), pem.clone()));
        certificate = Some(sha256);
    }
    let releases: Vec<Release<'_>> = std::iter::once(Release {
        file: &file,
        bytes: &release,
    })
    .chain(handed.iter().map(|(file, bytes)| Release { file, bytes }))
    .collect();
    let laid = [Laid {
        path: "/opt/llvm",
        tree: &llvm,
        access: Access::Run,
    }];
    let sandbox = Sandbox::with_helper(
        work.join(format!("sandbox-{arm}")),
        work.join(format!("packages-{arm}")),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox");
    println!("{load} {arm} {round}: environment {} packages, plan environment {:?}", environment.packages.len(), plan.environment.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>());
    let (vm_before, (user, system, faults)) = (vmstat(), children());
    let started = Instant::now();
    let realised = sandbox
        .realise(&Realisation {
            recipe: load,
            root: &environment.root,
            plan: &plan,
            release: Some(&file),
            releases: &releases,
            certificate,
            crates: &[],
            laid: &laid,
            jobs: JOBS,
        });
    let wall = started.elapsed().as_secs_f64();
    let (user2, system2, faults2) = children();
    let vm_after = vmstat();
    let ticks = 100.0;
    let (user, system) = (
        (user2 - user) as f64 / ticks,
        (system2 - system) as f64 / ticks,
    );
    let thp: Vec<String> = vm_after
        .iter()
        .map(|(name, after)| format!("{name}={}", after - vm_before.get(name).copied().unwrap_or(0)))
        .collect();
    println!(
        "RESULT\t{load}\t{arm}\t{round}\t{user:.2}\t{system:.2}\t{:.2}\t{wall:.2}\t{}\t{}\t{}",
        user + system,
        faults2 - faults,
        thp.join(","),
        if realised.is_ok() { "ok" } else { "failed" }
    );
    let realised =
        realised.unwrap_or_else(|error| panic!("{load} {arm}: {}", atomos_error::said(&error)));
    let mut out = Vec::new();
    writeln!(out, "# destination").expect("written");
    manifest(&realised.destination, &mut out);
    writeln!(out, "# debug").expect("written");
    manifest(&realised.debug, &mut out);
    writeln!(
        out,
        "# effective {}",
        realised.effective.as_deref().map_or("none".to_owned(), |bytes| Sha256::of(bytes).to_string())
    )
    .expect("written");
    let named = work.join("out").join(format!("{load}-{arm}-{round}.manifest"));
    std::fs::create_dir_all(named.parent().expect("a parent")).expect("a place");
    std::fs::write(&named, out).expect("the manifest");
    println!(
        "{load} {arm} {round}: {} destination entries, {} debug entries",
        realised.destination.len(),
        realised.debug.len()
    );
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    let work = PathBuf::from(&arguments[2]);
    match arguments[1].as_str() {
        "lay" => {
            let environment = laid(&work);
            eprintln!("laid: {} packages, made {:?}", environment.packages.len(), environment.made);
        }
        "run" => run(&work, &arguments[3], &arguments[4], &arguments[5]),
        other => panic!("{other}?"),
    }
    ExitCode::SUCCESS
}
```
