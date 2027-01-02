# SPDX-License-Identifier: Apache-2.0
"""Read an ecosystem lock, classify each entry by decision 0326 point 21, fetch
every acceptable entry by its URL over HTTPS, verify its hash, and lay it out in
the form the ecosystem's tool reads offline.  Run with python3 -I.

  lockfetch.py npm   <package-lock.json> <out npm cache dir>  <summary.json>
  lockfetch.py uv    <uv.lock>           <out wheel dir>      <summary.json> <cpXY>
  lockfetch.py cargo <Cargo.lock>        <out vendor dir>     <summary.json>
  lockfetch.py go    <go.sum>            <out GOPROXY dir>    <summary.json>

Downloads go through a store keyed by hash under $LAB_STORE.
"""
import base64, collections, concurrent.futures as cf, hashlib, io, json, os, re
import shutil, sys, tarfile, tomllib, urllib.parse, urllib.request, zipfile

STORE = os.environ.get("LAB_STORE", "/var/tmp/ecosystemrecipes-lab/store")
# Remedy switches (outside decision 0326's rules, for the trial only):
ALLOW_HOSTS = set(filter(None, os.environ.get("ALLOW_HOSTS", "").split(",")))
ALLOW_SHA1 = os.environ.get("ALLOW_SHA1") == "1"
UA = {"User-Agent": "lab-fetch/1"}
counts = collections.Counter()
examples = collections.defaultdict(list)
fetched_bytes = 0
failures = []


def note(cls, what):
    counts[cls] += 1
    if len(examples[cls]) < 8:
        examples[cls].append(what)


def download(url, algo, digest_hex):
    """Fetch url into the store unless present; verify algo digest; return path."""
    global fetched_bytes
    if not url.startswith("https://"):
        raise ValueError("not https: " + url)
    path = os.path.join(STORE, algo, digest_hex[:2], digest_hex)
    if os.path.exists(path):
        return path
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=180) as r:
                data = r.read()
            break
        except Exception as e:  # noqa: BLE001 - retry transient errors
            err = e
    else:
        raise RuntimeError(f"{url}: {err}")
    got = hashlib.new(algo, data).hexdigest()
    if got != digest_hex:
        raise RuntimeError(f"{url}: {algo} {got} != {digest_hex}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    import threading
    tmp = path + ".part%d.%d" % (os.getpid(), threading.get_ident())
    open(tmp, "wb").write(data)
    os.replace(tmp, path)
    fetched_bytes += len(data)
    return path


def parallel(jobs):
    """jobs: list of (key, fn). Returns {key: result}; records failures."""
    out = {}
    with cf.ThreadPoolExecutor(32) as ex:
        futs = {ex.submit(fn): key for key, fn in jobs}
        for f in cf.as_completed(futs):
            try:
                out[futs[f]] = f.result()
            except Exception as e:  # noqa: BLE001
                failures.append(f"{futs[f]}: {e}")
    return out


def total_size(paths):
    return sum(os.path.getsize(p) for p in paths)


# ---------------------------------------------------------------- npm
def npm(lock, cache, summary):
    d = json.load(open(lock))
    pk = d.get("packages")
    if pk is None:
        sys.exit("lockfileVersion 1 (no packages map)")
    jobs = []
    scripts, optional_platform, platform_skipped = [], [], []
    for key, e in pk.items():
        if key == "":
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        if e.get("hasInstallScript"):
            scripts.append(f"{name}@{e.get('version')}")
        if e.get("link"):
            note("path (link)", key)
            continue
        res = e.get("resolved")
        if res is None:
            if e.get("inBundle"):
                note("bundled in parent (no fetch)", key)
            elif "node_modules/" not in key:
                note("workspace member (project itself)", key)
            else:
                note("other (no resolved)", key)
            continue
        if res.startswith("file:"):
            note("path (file:)", res)
            continue
        if res.startswith(("git+", "git:", "github:")) or "codeload.github.com" in res:
            note("version control", res)
            continue
        if res.startswith("http://"):
            note("plain http", res)
            continue
        host = urllib.parse.urlparse(res).hostname
        if host != "registry.npmjs.org" and host not in ALLOW_HOSTS:
            note("other host", res)
            continue
        integ = e.get("integrity", "")
        sha512 = [x for x in integ.split() if x.startswith("sha512-")]
        algo = "sha512"
        if not sha512 and ALLOW_SHA1 and integ.startswith("sha1-"):
            sha512, algo = [integ], "sha1"
            note("REMEDY fetched by sha1", name)
        if not sha512:
            note("weak or missing hash", f"{name} {integ}")
            continue
        if host != "registry.npmjs.org":
            note("REMEDY fetched from allowed host", res)
        hexd = base64.b64decode(sha512[0].split("-", 1)[1]).hex()
        osl, cpul = e.get("os"), e.get("cpu")
        if osl or cpul:
            optional_platform.append(f"{name} os={osl} cpu={cpul} optional={e.get('optional', False)}")
            ok_os = not osl or ("linux" in osl) or any(x.startswith("!") and x != "!linux" for x in osl)
            ok_cpu = not cpul or ("x64" in cpul) or any(x.startswith("!") and x != "!x64" for x in cpul)
            if not (ok_os and ok_cpu):
                note("OK registry+sha512 (other platform, not fetched)", name)
                platform_skipped.append(name)
                continue
        note("OK registry+sha512", name)
        jobs.append((key, lambda res=res, hexd=hexd, algo=algo: (download(res, algo, hexd), hexd, algo)))
    got = parallel(jobs)
    # The npm cache's content store only: _cacache/content-v2/sha512/aa/bb/rest
    for path, hexd, algo in got.values():
        dst = os.path.join(cache, "_cacache", "content-v2", algo, hexd[:2], hexd[2:4], hexd[4:])
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if not os.path.exists(dst):
            os.link(path, dst) if same_fs(path, cache) else shutil.copyfile(path, dst)
    finish(summary, total_entries=len(pk) - 1, fetched=len(got),
           laid_out_bytes=total_size(p for p, _, _ in got.values()),
           has_install_script=scripts, platform_entries=optional_platform,
           platform_skipped=platform_skipped)


def same_fs(a, b):
    os.makedirs(b, exist_ok=True)
    return os.stat(a).st_dev == os.stat(b).st_dev


# ---------------------------------------------------------------- uv
def wheel_ok(fn, cp):
    """Is the wheel installable on CPython cp (e.g. 313) manylinux x86_64?"""
    parts = fn[:-4].split("-")
    pyt, abi, plat = parts[-3], parts[-2], parts[-1]
    plats = plat.split(".")
    if not any(p == "any" or (p.startswith("manylinux") and p.endswith("x86_64")) or p == "linux_x86_64"
               for p in plats):
        return False
    for t in pyt.split("."):
        if t in ("py3", "py2.py3") or t.startswith("py3"):
            if abi in ("none", "abi3"):
                return True
        m = re.fullmatch(r"cp3(\d+)", t)
        if m:
            v = int("3" + m.group(1))
            if abi == "abi3" and v <= cp:
                return True
            if v == cp and abi in (f"cp{cp}", "none", f"cp{cp}t") and not abi.endswith("t"):
                return True
    return False


def uv(lock, wheeldir, summary, cp):
    cp = int(cp)
    d = tomllib.load(open(lock, "rb"))
    jobs, sdist_only, no_wheel_here = [], [], []
    for p in d.get("package", []):
        nv = f"{p['name']}=={p.get('version')}"
        src = p.get("source", {})
        if "editable" in src or "virtual" in src:
            note("project itself (editable/virtual)", nv)
            continue
        if "git" in src:
            note("version control", f"{nv} {src['git']}")
            continue
        if "path" in src or "directory" in src:
            note("path", f"{nv} {src}")
            continue
        if "url" in src and urllib.parse.urlparse(src["url"]).hostname not in ALLOW_HOSTS:
            u = src["url"]
            note("plain http" if u.startswith("http://") else "other host (url source)", f"{nv} {u}")
            continue
        reg = src.get("registry", "") if "url" not in src else "https://pypi.org/simple"
        if "url" in src or (reg and urllib.parse.urlparse(reg).hostname in ALLOW_HOSTS):
            note("REMEDY allowed host", f"{nv} {src}")
            reg = "https://pypi.org/simple"
        if reg.startswith("http://"):
            note("plain http", nv)
            continue
        if reg not in ("https://pypi.org/simple", "https://pypi.org/simple/"):
            note("other host (index)", f"{nv} {reg}")
            continue
        wheels = p.get("wheels", [])
        sd = p.get("sdist")
        dists = [w for w in wheels if wheel_ok(w["url"].rsplit("/", 1)[1], cp)]
        if not wheels:
            sdist_only.append(nv)
        elif not dists:
            no_wheel_here.append(nv)
        if not dists and sd:
            dists = [sd]
        if not dists:
            note("no distribution", nv)
            continue
        if any(not x.get("hash", "").startswith("sha256:") for x in dists):
            note("weak or missing hash", nv)
            continue
        note("OK registry+sha256" + (" (sdist)" if dists[0] is sd else ""), nv)
        for x in dists:
            fn = urllib.parse.unquote(x["url"].rsplit("/", 1)[1])
            jobs.append((fn, lambda x=x, fn=fn: (download(x["url"], "sha256", x["hash"][7:]), fn)))
    got = parallel(jobs)
    os.makedirs(wheeldir, exist_ok=True)
    for path, fn in got.values():
        dst = os.path.join(wheeldir, fn)
        if not os.path.exists(dst):
            shutil.copyfile(path, dst)
    finish(summary, total_entries=len(d.get("package", [])), fetched=len(got),
           laid_out_bytes=total_size(p for p, _ in got.values()),
           sdist_only=sdist_only, no_wheel_for_this_platform=no_wheel_here)


# ---------------------------------------------------------------- cargo
def cargo(lock, vendor, summary):
    d = tomllib.load(open(lock, "rb"))
    jobs = []
    for p in d.get("package", []):
        nv = f"{p['name']}-{p['version']}"
        src = p.get("source")
        if src is None:
            note("workspace member (project itself)", nv)
            continue
        if src.startswith("git+"):
            note("version control" + (" (no checksum)" if "checksum" not in p else ""), f"{nv} {src}")
            continue
        if src in ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"):
            ck = p.get("checksum")
            if not ck:
                note("weak or missing hash", nv)
                continue
            note("OK registry+sha256", nv)
            url = f"https://static.crates.io/crates/{p['name']}/{p['name']}-{p['version']}.crate"
            jobs.append((nv, lambda url=url, ck=ck, nv=nv: (download(url, "sha256", ck), ck, nv)))
            continue
        note("other host (registry)", f"{nv} {src}")
    got = parallel(jobs)
    os.makedirs(vendor, exist_ok=True)
    for path, ck, nv in got.values():
        dst = os.path.join(vendor, nv)
        if os.path.isdir(dst):
            continue
        tmp = dst + ".tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
        with tarfile.open(path) as t:
            t.extractall(tmp, filter="data")
        inner = os.path.join(tmp, nv)
        json.dump({"files": {}, "package": ck}, open(os.path.join(inner, ".cargo-checksum.json"), "w"))
        os.replace(inner, dst)
        os.rmdir(tmp)
    finish(summary, total_entries=len(d.get("package", [])), fetched=len(got),
           laid_out_bytes=total_size(p for p, _, _ in got.values()))


# ---------------------------------------------------------------- go
def go_escape(s):
    return "".join("!" + c.lower() if c.isupper() else c for c in s)


def h1_of_files(files):
    """Go's dirhash.Hash1 over [(name, bytes)]."""
    summ = "".join("%s  %s\n" % (hashlib.sha256(data).hexdigest(), name) for name, data in sorted(files))
    return "h1:" + base64.b64encode(hashlib.sha256(summ.encode()).digest()).decode()


def go_fetch(mod, ver, kind, h1):
    """kind 'mod' or 'zip'; fetch from proxy.golang.org, check h1 against go.sum."""
    global fetched_bytes
    url = f"https://proxy.golang.org/{go_escape(mod)}/@v/{go_escape(ver)}.{kind}"
    key = hashlib.sha256(url.encode()).hexdigest()
    path = os.path.join(STORE, "go", key[:2], key)
    if os.path.exists(path):
        return path
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=180) as r:
                data = r.read()
            break
        except Exception as e:  # noqa: BLE001
            err = e
    else:
        raise RuntimeError(f"{url}: {err}")
    if kind == "mod":
        got = h1_of_files([("go.mod", data)])
    else:
        z = zipfile.ZipFile(io.BytesIO(data))
        prefix = f"{mod}@{ver}/"
        files = []
        for n in z.namelist():
            if not n.startswith(prefix):
                raise RuntimeError(f"{url}: zip entry {n} outside {prefix}")
            files.append((n, z.read(n)))
        got = h1_of_files(files)
    if got != h1:
        raise RuntimeError(f"{url}: {got} != go.sum {h1}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path + ".part", "wb").write(data)
    os.replace(path + ".part", path)
    fetched_bytes += len(data)
    return path


def go(gosum, proxy, summary):
    lines = [l.split() for l in open(gosum) if l.strip()]
    jobs = []
    versions = collections.defaultdict(set)
    for mod, ver, h in lines:
        kind = "mod" if ver.endswith("/go.mod") else "zip"
        v = ver[: -len("/go.mod")] if kind == "mod" else ver
        if not h.startswith("h1:"):
            note("weak or missing hash", f"{mod} {ver} {h}")
            continue
        note(f"OK proxy+h1 ({kind})", f"{mod}@{v}")
        versions[mod].add(v)
        jobs.append((f"{mod}@{v}.{kind}", lambda m=mod, v=v, k=kind, h=h: (go_fetch(m, v, k, h), m, v, k)))
    got = parallel(jobs)
    for path, m, v, k in got.values():
        base = os.path.join(proxy, go_escape(m), "@v")
        os.makedirs(base, exist_ok=True)
        dst = os.path.join(base, f"{go_escape(v)}.{k}")
        if not os.path.exists(dst):
            shutil.copyfile(path, dst)
        info = os.path.join(base, f"{go_escape(v)}.info")
        if not os.path.exists(info):
            json.dump({"Version": v}, open(info, "w"))
    for m, vs in versions.items():
        base = os.path.join(proxy, go_escape(m), "@v")
        if os.path.isdir(base):
            open(os.path.join(base, "list"), "w").write("".join(v + "\n" for v in sorted(vs)))
    finish(summary, total_entries=len(lines), modules=len(versions), fetched=len(got),
           laid_out_bytes=total_size(p for p, _, _, _ in got.values()))


def finish(summary, **kw):
    out = dict(counts=dict(counts), examples=dict(examples), fetched_bytes_new=fetched_bytes,
               fetch_failures=failures, **kw)
    json.dump(out, open(summary, "w"), indent=1)
    short = {k: v for k, v in out.items() if k not in ("examples", "platform_entries")}
    print(json.dumps(short, indent=1))
    if failures:
        print("FETCH-FAILURES", len(failures))
        sys.exit(3)


if __name__ == "__main__":
    eco = sys.argv[1]
    {"npm": npm, "uv": uv, "cargo": cargo, "go": go}[eco](*sys.argv[2:])
