# 0178 -- Which upstream releases of adopted code are urgent

**Date:** 2026-12-22
**Question:** The watch of adopted code's upstream (decision 0125 §6,
changed 2026-12-22) gives a new release 14 days to be read, and 2 where it
"speaks of security". Which lines of a release show that: the words
"security", "soundness" and "CVE" alone, or more?
**Answer:** **The words alone would have missed both soundness fixes in
rustix's 15 releases after 1.0.0 and marked one release, for a line of
documentation. A changed comment that justifies unsafe code (`// SAFETY:`,
`// Safety:`, a `# Safety` section) marks both fixes, and 7 of the 29
releases of the four adopted upstreams are urgent in all.** The watch
counts both signals.

---

## Input

The four upstreams `ci/adopted.tsv` follows, and the files each adopting
crate follows as `ci/adopted/<upstream>.sha256` names them at develop
3f0965eb9 (2026-12-22). Every release of each series that is neither
yanked nor a pre-release, from the first named below to the version
followed, as crates.io serves its `.crate` (each checked against the
index's checksum):
- rustix 1.0.0 to 1.1.7: 15 releases after 1.0.0, 82 files followed;
- rug 1.27.0 to 1.30.0: 4 releases, 12 files followed;
- gmp-mpfr-sys 1.6.5 to 1.7.1: 4 releases (1.6.6 is not on crates.io), 3
  files followed;
- calloop 0.13.0 to 0.14.5: 6 releases, 13 files followed.

The fourth upstream adopted since, wayland-scanner, follows the release it
was taken from, so it has no release to read.

## Method

Each release is compared with the release before it, which is how
the Python watch, `ci/adopted.py watch`, read them (`assess`): the lines it removes or adds
in a file the crate follows, and in the changelog at the root of the
`.crate`. Counted on those lines:
- **words**: lines `SECURITY` matches -- the brief's three words,
  "unsound" and "undefined behaviour" as RustSec words them, the names of
  memory errors, "vulnerability", an advisory's identifiers;
- **safety comments**: lines `SAFETY_COMMENT` matches;
- **`unsafe`**: lines holding the word `unsafe`, for comparison;
- **urgent**: what `assess` decides, which is words or safety comments.

The known soundness fixes are RustSec's RUSTSEC-2026-0486 (rustix 1.1.6,
extended attributes) and rustix 1.0.8's `setns` (a SAFETY comment that
says "This is not actually safe", where the function is deprecated).

The script, run from the repository's root as
`python3 -I measure-0178.py . <a directory for the .crate files>
<adopted.py>`, calls the Python watch's own functions. That watch is
deleted since 2026-12-26 (block onewatch2): its file is taken from the
last commit that held it, `git show fc5877507d:ci/adopted.py >
adopted.py`, so that the measurement runs again as it ran. The watch that
replaced it, the scheduled job `upstream-watch`, decides the same column
**urgent** by `survey::speaks_of_security` over `survey::changed_lines`
(`crates/atomos-ci/src/watch/survey.rs`), the predicate ported with this
measurement's cases as its tests, and with one change found on the real
network since: a name of code joined by `_` is one word, so MiniJinja's
`undefined_behavior()` no longer reads as "undefined behaviour". Its
answer for a release is the item it opens, `urgent` or `routine`, in the
journal of a run (`cargo xtask schedule run upstream-watch`, its state
beneath a scratch `HOME`, a checkout whose crates follow the series'
first releases).

```python
# Measurement 0178: which changed lines mark an upstream release urgent.
# python3 -I measure-0178.py <atomos checkout> <directory of .crate files> <adopted.py>
import importlib.util
import json
import pathlib
import re
import sys
import urllib.request

root, crates = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("adopted", sys.argv[3])
adopted = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adopted)
UNSAFE = re.compile(r"\bunsafe\b")
SERIES = {"rustix": "1.0.0", "rug": "1.27.0", "gmp-mpfr-sys": "1.6.5", "calloop": "0.13.0"}


def get(url):
    request = urllib.request.Request(url, headers={"User-Agent": adopted.AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


print("| Release | Files changed | Lines with words | Safety comments changed | Lines with `unsafe` | Urgent |")
print("| --- | ---: | ---: | ---: | ---: | --- |")
for name, first in SERIES.items():
    kept = adopted.kept(root / f"ci/adopted/{name}.sha256")
    follows = [row[3] for row in adopted.registry(root) if row[1] == name][0]
    index = get(f"{adopted.INDEX}/{adopted.index_path(name)}").decode()
    entries = [json.loads(line) for line in index.splitlines() if line.strip()]
    versions = [entry for entry in adopted.newer(entries, first) if adopted.version_key(entry["vers"]) <= adopted.version_key(follows)]
    chain = [entry for entry in entries if entry["vers"] == first] + versions
    files = []
    for entry in chain:
        path = crates / f"{name}-{entry['vers']}.crate"
        if not path.exists():
            path.write_bytes(adopted.fetch_crate(get, name, entry["vers"], entry["cksum"]))
        files.append((entry["vers"], adopted.crate_contents(path.read_bytes())))
    for (_before_version, before), (version, release) in zip(files, files[1:]):
        touched = sorted(path for path in kept if before.get(path) != release.get(path))
        sections = [(path, adopted.changed_lines(before.get(path), release.get(path))) for path in touched]
        sections += [(path, adopted.changed_lines(before.get(path), release[path]))
                     for path in sorted(release) if adopted.CHANGELOG.fullmatch(path)]
        lines = [line for _path, changed in sections for line in changed]
        words = sum(1 for line in lines if adopted.SECURITY.search(line))
        safety = sum(1 for line in lines if adopted.SAFETY_COMMENT.search(line))
        unsafe = sum(1 for line in lines if UNSAFE.search(line))
        urgency = adopted.assess("d", name, version, kept, before, release)[1]
        print(f"| {name} {version} | {len(touched)} | {words} | {safety} | {unsafe} | {'yes' if urgency == 'security' else ''} |")
```

## Results

The script's output, as it printed it:

| Release | Files changed | Lines with words | Safety comments changed | Lines with `unsafe` | Urgent |
| --- | ---: | ---: | ---: | ---: | --- |
| rustix 1.0.1 | 0 | 0 | 0 | 0 |  |
| rustix 1.0.2 | 15 | 0 | 4 | 10 | yes |
| rustix 1.0.3 | 29 | 0 | 0 | 0 |  |
| rustix 1.0.4 | 5 | 0 | 0 | 0 |  |
| rustix 1.0.5 | 1 | 0 | 0 | 0 |  |
| rustix 1.0.6 | 3 | 2 | 0 | 0 | yes |
| rustix 1.0.7 | 1 | 0 | 0 | 0 |  |
| rustix 1.0.8 | 3 | 0 | 3 | 5 | yes |
| rustix 1.1.1 | 27 | 0 | 1 | 14 | yes |
| rustix 1.1.2 | 3 | 0 | 0 | 0 |  |
| rustix 1.1.3 | 7 | 0 | 0 | 0 |  |
| rustix 1.1.4 | 3 | 0 | 0 | 1 |  |
| rustix 1.1.5 | 22 | 0 | 0 | 4 |  |
| rustix 1.1.6 | 12 | 0 | 10 | 36 | yes |
| rustix 1.1.7 | 15 | 0 | 0 | 3 |  |
| rug 1.28.0 | 11 | 0 | 4 | 6 | yes |
| rug 1.28.1 | 12 | 0 | 1 | 2 | yes |
| rug 1.29.0 | 8 | 0 | 0 | 12 |  |
| rug 1.30.0 | 4 | 0 | 0 | 0 |  |
| gmp-mpfr-sys 1.6.7 | 1 | 0 | 0 | 0 |  |
| gmp-mpfr-sys 1.6.8 | 0 | 0 | 0 | 0 |  |
| gmp-mpfr-sys 1.7.0 | 3 | 0 | 0 | 9 |  |
| gmp-mpfr-sys 1.7.1 | 1 | 0 | 0 | 0 |  |
| calloop 0.14.0 | 5 | 0 | 0 | 2 |  |
| calloop 0.14.1 | 7 | 0 | 0 | 0 |  |
| calloop 0.14.2 | 1 | 0 | 0 | 0 |  |
| calloop 0.14.3 | 3 | 0 | 0 | 0 |  |
| calloop 0.14.4 | 6 | 0 | 0 | 0 |  |
| calloop 0.14.5 | 11 | 0 | 0 | 1 |  |

The two lines with words in rustix 1.0.6 are the same line of
documentation, removed and added again, about `Pid`: "Passing a negative
number doesn't invoke undefined behavior". The memory errors' names
("use-after-free", "out-of-bounds", "double free" and the like) and
"vulnerability" are on none of the 29 releases' changed lines. So they
cost nothing here, and they catch a changelog that uses them.

`unsafe` alone tells little. It is on a changed line of 7 of the 14 rustix
releases that change a followed file (1.0.2, 1.0.8, 1.1.1, 1.1.4, 1.1.5,
1.1.6, 1.1.7), and of 13 of the 27 such releases of the four upstreams. A
changed safety comment is the narrower signal: a soundness fix changes the
reasoning beside the unsafe code it fixes, whether or not its author writes
the word.

## Amended 2026-12-30: "undefined behaviour" in code counts beside `unsafe`

On the real network the watch found MiniJinja's documentation of its own
templates -- "with strict undefined behavior.", "undefined behavior is
used." -- urgent, for a template's undefined values that have nothing to do
with memory (A54-1, clarity point 2). Since then "undefined behaviour"
counts as a sign of security in a line of the changelog and in a commit's
subject, as before, and in a changed line of C, C++ or assembly, which
have no safe subset, but in a changed line of other code only where the
same release's changed lines in the files followed change `unsafe` code
(`security::Said`, `security::is_unchecked`; the predicate, `speaks_of_security`, moved with them into `crates/atomos-ci/src/watch/security.rs`); every other word and the safety comments count as
before. Read again by that rule from the table above, no figure changes
but one: rustix 1.0.6's two lines are documentation in a release that
changes no line holding `unsafe`, so the release is no longer urgent, and
6 of the 29 releases are; both soundness fixes stay marked, by their
safety comments. The watch's test
`undefined_behaviour_is_urgent_beside_unsafe_code_or_in_the_changelog`
holds the rule.

## Limits

- 29 releases and two known soundness fixes are a small sample. The
  signals catch both fixes and mark 7 releases, a quarter. An urgent item
  that turns out to be routine costs twelve days of slack. A soundness fix
  marked routine costs up to two weeks unread, and an advisory, once
  published, fails the `deps` stage at once in any case.
- A comment that only moves is a change too: `changed_lines` compares
  lines, not their meaning.
- A soundness fix that changes no safety comment and no word in a changelog
  goes unmarked until RustSec publishes an advisory. The advisory is the
  signal that gates.
