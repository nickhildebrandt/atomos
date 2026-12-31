# 0564 — The package catalogue read once, and lazily

**Date:** 2026-12-30
**Question:** Every build, warm ones included, reads the kept tables of
the archive's package indexes (`atomos_engine::index`, the "Read package
indexes" stage) and parses every package's relationships -- seventy
thousand of them -- before the resolver asks for the few hundred a
machine installs; the resolver's universe is then worked out of all of
them again, and each machine of a command does both for itself (brief
buildspeed-r9-5, addendum simpler-r36-5). Is that work a tenth or more of
reading a table the store serves -- the brief's bar for building anything
-- and what does reading a package's relationships at its first asking
(the brief's option (b)) leave of it?
**Answer:** **Far above the bar, and about half of it goes.** Before, the
catalogue and the universe took 2,992 million of the 3,776 million
instructions of reading the served tables of trixie, its updates and
security (71,397 packages): the rest, 784 million, is the store's reading
and the seal's SHA-256. Resolving gw01's packages then chose 245
packages, the desktop's 620: the relationships of those alone are what a
resolution reads (counted as below; the lookups of a candidate by its name
were not counted). Reading the relationships and the
source at the first asking, keeping the table's text once and the
catalogue a sorted list over it, and working out the candidates once, the
same reading takes 1,942 million (×0.51); the catalogue and universe
1,159 million (×0.39). Allocations fall from 2,531,481 blocks to 803,575,
the peak from 248 MB to 137 MB. Every machine of one command now takes
one catalogue (REQ-BUILD-788): a command of two machines reads it once,
not twice.

---

## Input

Debian's archive as `upstream::ask` heard it on 2026-12-30 through the
network's mirrors: the amd64 indexes of trixie (main, contrib, non-free,
non-free-firmware), trixie-updates and trixie-security, 12 indexes, read
whole into a store of their own (`index::read` with a fetcher, once),
then read back from that store by a process of their own for each count,
which may fetch nothing.

| | Before | After |
| --- | ---: | ---: |
| Packages | 71,397 | 71,399 |
| Names | 69,994 | 69,994 |
| Packages that provide something | 13,588 | 13,588 |
| Kept tables, bytes | 27,541,698 | 27,543,076 |

The archive moved by two packages between the two readings (a security
update), each version's store filled when it was counted: the tables'
size differs by 0.005 %.

The machines' names: two lists of package names, each the distinct names
of the `packages` of one build record (`<machine>.manifest.json`), sorted,
a name a line -- `gw01.names` from the record of `examples/office`'s gw01
(245 names), `desktop.names` from the record of `examples/laptop-desktop`'s
kq7zvx (619 names), both the first builds of the QEMU run of the lane
basesdk2 on 2026-12-29 (develop of that day). The same lists come of
building either machine and reading its record:

```sh
python3 -I -c 'import json, sys
print("".join(sorted({p["name"] + "\n" for p in json.load(open(sys.argv[1]))["packages"]})), end="")' \
  gw01.manifest.json > gw01.names
```

Each list is asked of the resolver as one environment
(`resolve::environment`, `Variant::Required`), the names no index has left
out (244 and 619 asked). What was counted of the resolution is how many
packages it chose (245 and 620): in the changed reader a package's
relationships are read exactly where the resolver adds it to what it
chooses (`resolve::Candidate::chosen`), so this is the count of rows whose
relationships are read; the base read all 71,397. The lookups of a
candidate by its name (`Universe::candidate`, `installable`), which read
nothing of a row, were not counted.

## Versions

- Before: develop `64adf22ddc5` (the lane's base).
- After: the same with the lane catalogueonce's staged change on it.

## Hardware

Azure Standard_D64alds_v7 Spot build VMs (AMD EPYC 9V45, 64 vCPU, 125 GiB,
Debian 13, kernel `6.12.*-cloud-amd64`): atomos-build12 before,
atomos-build8 after. Callgrind counts instructions, the same on either for
one binary and one input; Valgrind hides the SHA extensions, so the seal's
SHA-256 is counted at the generic code's cost in both.

## Command lines

A probe of the lane's own, not in the tree: an example of
`atomos-modules`, `crates/atomos-modules/examples/catalogue_count.rs`,
whose source is the appendix below -- the same source built on either
version, whose public interface it uses alike. Three modes: `fill DIR LIST`
(ask the archive, read every index into the store at `DIR`, write the
indexes' lines to `LIST`), `served DIR LIST PHASE [NAMES]` (read the
indexes back from the store, nothing fetched: phase 0 the tables alone,
1 `index::read`, 2 and `Universe::of`, 3 and the resolution of `NAMES`).
On the build VM, in the version's checkout with the probe laid in it, the
two lists beside it, `OUT` a directory of its own:

```sh
OUT=/srv/work/slots/$(id -un)/catalogueonce-probe
mkdir -p "$OUT"
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
cargo build --locked --release -p atomos-modules --example catalogue_count
EXE=target/release/examples/catalogue_count
$EXE fill "$OUT/cache" "$OUT/list"
for phase in 0 1 2; do
  valgrind --tool=callgrind --callgrind-out-file="$OUT/cg.$phase" \
    $EXE served "$OUT/cache" "$OUT/list" $phase
done
for names in gw01 desktop; do
  valgrind --tool=callgrind --callgrind-out-file="$OUT/cg.3.$names" \
    $EXE served "$OUT/cache" "$OUT/list" 3 $names.names
done
for phase in 1 2; do
  valgrind --tool=dhat --dhat-out-file="$OUT/dhat.$phase" \
    $EXE served "$OUT/cache" "$OUT/list" $phase
done
callgrind_annotate --inclusive=yes "$OUT/cg.2"
```

## Raw numbers

Instructions (callgrind's `Collected`), each a whole process, its end
included -- the catalogue dropped:

| Phase | Before | After | Factor |
| --- | ---: | ---: | ---: |
| 0: the store's tables read and their seals checked | 783,548,310 | 783,589,224 | 1.000 |
| 1: and `index::read` | 3,314,021,014 | 1,946,299,088 | 0.587 |
| 2: and `Universe::of` | 3,776,031,782 | 1,942,474,493 | 0.514 |
| 3: and gw01 resolved (245 packages) | 3,792,989,795 | 1,960,992,444 | 0.517 |
| 3: and the desktop resolved (620 packages) | 3,814,557,207 | 1,990,810,352 | 0.522 |

The catalogue's own part (phase 1 less phase 0): 2,530,472,704 before,
1,162,709,864 after (×0.459); with the universe (phase 2 less phase 0)
2,992,483,472 and 1,158,885,269 (×0.387). The resolution itself (phase 3
less phase 2) costs a little more after, as it reads the relationships it
asks for: gw01 17.0 million before and 18.5 after, the desktop 38.5 and
48.3.

Before, by `callgrind_annotate --inclusive=yes` of phase 2: the
relationships read (`relation::read`) 894 million, what is provided
(`provides::read`) 280 million, `Universe::of` 444 million, the dropped
catalogue 421 million, `malloc` 454 and `free` 442 million, the seals'
SHA-256 770 million. A first version of the change (a sorted list of the
entries themselves, sorted where they lay) counted 2,251,600,182 in phase
1, of which sorting and moving the entries took 733 million; the version
counted above sorts their places and moves each entry once.

Allocations (dhat):

| Phase | | Before | After |
| --- | --- | ---: | ---: |
| 1 | total | 324,007,729 bytes in 2,436,184 blocks | 277,085,606 bytes in 803,570 blocks |
| 1 | at the peak | 247,924,001 bytes in 2,047,373 blocks | 137,329,416 bytes in 568,179 blocks |
| 2 | total | 360,648,065 bytes in 2,531,481 blocks | 277,084,438 bytes in 803,575 blocks |
| 2 | at the peak | 247,925,217 bytes in 2,047,377 blocks | 137,328,504 bytes in 568,176 blocks |

## Conclusion

- The work the brief asks after is 79 % of reading a served table, far
  above its tenth: built, as option (b) -- the relationships and the
  source read at a package's first asking (`index::Entry::relationships`),
  what each package provides read with its table, the candidates worked
  out once as the catalogue is read -- with no change of the kept table's
  form: the INDEX epoch moves once, as the reader's code changed, and the
  tables are derived again once.
- A row whose relationships do not read is refused where the resolver or
  a check of the build asks for it, naming the index its table was kept
  for (REQ-BUILD-787); a row nobody asks for holds no build.
- What is left is the store's reading and its seal (784 million, the
  SHA-256 most of it, run with the SHA extensions outside Valgrind) and
  the catalogue's own reading of each row: what each package provides,
  its place, its key. Keeping the parsed table in the store -- the
  brief's option (a) -- would trade the rest of the reading for a form of
  the table of its own and a moved epoch; not taken.
- The machines of one command share the archive's state, its catalogue
  and the sandbox's readiness (REQ-BUILD-788): no wall time was measured
  for it here; the count above is what each machine after the first no
  longer spends.

## Appendix: the probe

`crates/atomos-modules/examples/catalogue_count.rs`, as it was run on both
versions:

```rust
// SPDX-License-Identifier: Apache-2.0

//! Scratch probe of catalogueonce (never committed): the archive's indexes
//! read into a store once, then read back from it in phases, each phase a
//! process of its own for callgrind to count.

use std::collections::BTreeSet;

use atomos_engine::index::{self, Index};
use atomos_engine::resolve::{self, Universe};
use atomos_engine::store::Cache;
use atomos_engine::upstream::Unfetched;
use atomos_modulekit::packages::Variant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        "fill" => fill(&args[2], &args[3]),
        "served" => served(&args[2], &args[3], args[4].parse().unwrap(), args.get(5)),
        other => panic!("{other}"),
    }
}

fn fill(dir: &str, list: &str) {
    let client = atomos_oci::fetch::Fetcher::default();
    let fetch = |url: &str| client.bytes(url, 64 << 20).map_err(Unfetched::from);
    let registry = atomos_modules::registry().unwrap();
    let cache = Cache::at(dir).unwrap();
    let heard = atomos_engine::upstream::ask(
        (&registry, &cache),
        true,
        (&atomos_engine::mirror::Mirrors::network(), &[]),
        &fetch,
        std::time::SystemTime::now(),
    );
    let (catalogue, unkept) = index::read(&heard.indexes, &cache, &|path: &str| {
        fetch(&atomos_engine::mirror::address(path))
    })
    .unwrap();
    assert!(unkept.is_empty(), "{unkept:?}");
    let mut out = String::new();
    for index in &heard.indexes {
        out.push_str(&index.line().unwrap());
        out.push('\n');
        eprintln!("index {} {} {} bytes", index.dists, index.path, index.size);
    }
    std::fs::write(list, out).unwrap();
    let names: BTreeSet<&str> = catalogue.packages().map(|((name, _, _), _)| name).collect();
    let provides: usize = catalogue
        .packages()
        .filter(|(_, entry)| !entry.provides.is_empty())
        .count();
    eprintln!(
        "packages {} names {} with-provides {provides}",
        catalogue.packages().count(),
        names.len()
    );
}

fn served(dir: &str, list: &str, phase: u8, names: Option<&String>) {
    let cache = Cache::at(dir).unwrap();
    let indexes: Vec<Index> = std::fs::read_to_string(list)
        .unwrap()
        .lines()
        .map(|line| Index::from_line(line).unwrap())
        .collect();
    let nowhere = |path: &str| -> Result<Vec<u8>, Unfetched> { panic!("{path} fetched") };
    if phase == 0 {
        let mut bytes = 0;
        let mut seen = BTreeSet::new();
        for index in &indexes {
            if seen.insert(index.sha256.clone()) {
                bytes += cache.index_table(&index.sha256).unwrap().len();
            }
        }
        eprintln!("phase 0: table bytes {bytes}");
        return;
    }
    let (catalogue, _) = index::read(&indexes, &cache, &nowhere).unwrap();
    if phase == 1 {
        eprintln!("phase 1: empty {}", catalogue.is_empty());
        return;
    }
    let universe = Universe::of(&catalogue);
    if phase == 2 {
        eprintln!("phase 2: empty {}", catalogue.is_empty());
        return;
    }
    let wanted: Vec<String> = std::fs::read_to_string(names.unwrap())
        .unwrap()
        .lines()
        .filter(|name| catalogue.names(name))
        .map(str::to_owned)
        .collect();
    match resolve::environment(&universe, Variant::Required, &wanted) {
        Ok(chosen) => eprintln!("phase 3: wanted {} chosen {}", wanted.len(), chosen.len()),
        Err(error) => eprintln!("phase 3: refused {error}"),
    }
}
```
