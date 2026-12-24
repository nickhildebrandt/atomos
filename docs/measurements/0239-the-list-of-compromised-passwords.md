# 0239 -- The list of compromised passwords: sources, size and format

**Date:** 2026-12-23
**Question:** The owner decided (2026-12-23, 07:33) that the large list of
compromised passwords belongs where passwords are set -- Identity and the
vault, not every image -- and asked whether ten million passwords need
60 MB (his figure: ten million 48-bit fingerprints at 6 bytes each; the
format of 2026-12-22 stored 4 bytes each and would have taken 40.3 MB), or
can be halved or better. Which source gives such a list without SHA-1, how many
entries are worth it, which format stores it best, and what does a false
match mean for a person?
**Answer:** **24.2 MB for 7,177,785 passwords**, 40 % of the 60 MB (and
60 % of the 40.3 MB the format of 2026-12-22 would have taken for all ten
million, at 4 bytes and a share of its index each), with the same 48-bit
SHA-256 fingerprints and so the same rare false match (about 1 in 40
million lookups). Two levers make it: of Pwdb-Public's ten million most
frequent passwords (a thousand million leaked credentials, published in
plain text under the MIT License: no SHA-1), only 69.6 % have the 8
characters any policy can ask for, so the rest can never be chosen and are
left out (40.3 MB to 29.0); and the fingerprints are stored sorted and
Golomb-Rice coded, 27.0 bits each instead of 32 (29.0 MB to 24.2) -- 1.3 %
above the fewest bits any format can store such a set in. The `atomos`
tool, whose passphrases always need 15 characters, carries only those
passwords of the list: 133,836 in 0.55 MB. Every machine keeps the common
list (500,463 passwords), 1.9 MB instead of 2.2.

---

## Input and hardware

- **Sources**, all as SecLists carries them at revision
  `d3d6b5508b08e469e2e59560e6251b9f0fbf10f3`, each held to its SHA-256 in
  `crates/atomos-password-policy/data/sources.tsv`:
  `Pwdb_top-10000000.txt` (Pwdb-Public, MIT: the ten million most frequent
  of a thousand million credentials, in order of frequency),
  `xato-net-10-million-passwords-1000000.txt` and
  `100k-most-used-passwords-NCSC.txt` (the common list's two, M6.28),
  `xato-net-10-million-passwords.txt` (Mark Burnett's whole list, 5,189,454
  passwords: held out, to count false matches on real passwords no source
  holds), and `Leaked-Databases/rockyou-withcount.txt.tar.gz` (RockYou's
  32,603,388 accounts with the count of each password: the measure of real
  use; read by the research script alone, in no list, and so not in the
  record; pinned here instead: 56,018,073 bytes, SHA-256
  `f006343ca69dbf6de1e71b93895e0571f115be0a0226bc9df4d83526e11bbe2b`,
  fetched again on atomos-build3 on 2026-12-23 to pin it).
- **Normal form and filter**: every password as the crate takes it, NFKC,
  8 to 120 characters, no control character (decision 0270).
- **Hardware**: the developer workstation, AMD Ryzen 7 PRO 8700G, 16
  threads, Linux 6.12, shared with other lanes' builds (load average 34 to
  90 during the runs, so times are upper bounds); the release profile of
  the workspace (fat LTO, one codegen unit). A departure: measurements run
  on the build VMs, and these ran on the workstation, with a scratch bench
  of crates from outside the workspace. The counts, sizes and rates do
  not depend on the machine, and the times rank the formats only, which
  is all the choice reads from them; they were not taken again.

## How many entries are worth it

The research script of the appendix (Python 3, `unicodedata`'s NFKC, run
as `python3 -I coverage.py <directory of the lists>`, 10 minutes), its
output in tables:

| List | Passwords | of 8+ characters | of 15+ characters |
| --- | ---: | ---: | ---: |
| Pwdb-Public, top 10 million | 10,000,000 | 6,958,234 | 124,083 |
| Mark Burnett's whole list | 5,189,454 | 3,199,679 | 141,032 |
| the common list's two sources (M6.28) | 1,099,840 lines | 500,463 | 11,157 |
| Pwdb with the common list's sources (the extensive list) | | 7,177,785 | 133,836 |

Share of RockYou's accounts whose password a list holds, by the
password's length (RockYou is a different leak from 2009; Pwdb's thousand
million credentials may include it, so the Pwdb figures are an upper
bound):

| Accounts | count | common list | Pwdb top 100 k | 500 k | 1 M | 2 M | 5 M | 10 M |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| every password | 32,603,048 | 40.0 % | 32.2 % | 43.2 % | 47.7 % | 51.5 % | 55.9 % | 58.9 % |
| 8+ characters | 16,417,817 | 25.5 % | 20.9 % | 29.6 % | 33.4 % | 36.7 % | 40.8 % | 43.7 % |
| 15+ characters | 438,110 | 1.4 % | 1.1 % | 2.1 % | 2.7 % | 3.4 % | 4.3 % | 5.0 % |

The first row counts the passwords of one character and more: RockYou's
32,603,388 accounts less the one line of 340 accounts whose password is
empty. Every line of the file is read and none is passed over (counted
again on atomos-build3, 2026-12-23).

Share of RockYou's *popular* passwords -- those an attacker tries first --
a list holds:

| RockYou passwords used | 8+ chars: how many | common list | Pwdb 10 M | 15+ chars: how many | common list | Pwdb 10 M |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| twice or more | 1,289,266 | 9.6 % | 49.3 % | 17,922 | 1.3 % | 14.5 % |
| ten times or more | 103,537 | 54.1 % | 98.4 % | 449 | 20.5 % | 85.3 % |
| a hundred times or more | 6,328 | 94.8 % | 99.9 % | 18 | 72.2 % | 100 % |

Read: each doubling of the list adds about three points of accounts; what
the ten million add over the common list is mostly the popular passwords
of the middle ranks (a password ten people chose: 54 % to 98 %). NIST SP
800-63B-4 (§3.1.1.2) asks for a list "of sufficient size to prevent
subscribers from choosing passwords that attackers are likely to guess
before reaching the attempt limit" and calls excessively large lists "of
little incremental security benefit" against online guessing, which the
throttle bounds (24 guesses a day after the first hour, decision 0270);
its appendix A: the list "only needs to include entries that meet" the
minimum length. Identity's passwords are guessed online, where the ten
million reach every password used ten times; an administrator's key file
can be attacked offline, where every listed password counts, and there the
length rule leaves 133,836. Fifty million could not be measured: no
plain-text list of that rank exists beside Have I Been Pwned's SHA-1 corpus.

## Sources

| Source | Form | Licence | Ranked | Size |
| --- | --- | --- | --- | --- |
| Have I Been Pwned, Pwned Passwords | SHA-1 or NTLM with counts, about 10^9 | CC BY 4.0 | by count | all of its 16^5 ranges to rank a slice |
| Pwdb-Public (Pwdb_top-10000000.txt) | plain text | MIT | by frequency in 10^9 credentials | 94 MB |
| Mark Burnett's 10 million (xato) | plain text | as SecLists (MIT) | by frequency, 2015 | 48 MB |
| RockYou | plain text with counts | as SecLists (MIT); a single 2009 leak | by count | 254 MB |

Have I Been Pwned's slice would have to be looked up by SHA-1, which the
cryptography standard (decision 0074) does not admit; Pwdb-Public gives a
ranked list of the same order from a larger corpus in plain text, so
every list is fingerprinted by SHA-256 like the common one, and the
question of SHA-1 as a lookup key does not arise. RockYou is one leak,
dominated by one site's users; it serves as the measure here, not as a
source.

## Formats

A scratch bench (Rust 1.100.1; `xorf` 0.11.0 without its default
features, `ptr_hash` 2.1.5, `ribbon-filter` 0.2.0, `sha2`, all outside the
workspace) built each format from the extensive list's 7,177,785
fingerprints (the first 64 bits of each password's SHA-256), measured its
size, its false matches on ten million random keys not in the set, a
million lookups (half listed, seven passes, the median; two runs, the
host's load at 56 to 84, so the times are a ranking, not absolutes), its
build twice for determinism, and what a changed byte does to it:

| Format | Parameters | Bytes | Bits a key | False matches, theory / measured | Lookup ns | Built twice the same | A changed byte |
| --- | --- | ---: | ---: | --- | ---: | --- | --- |
| former (M6.28) | 48 bits, 65,536 buckets, 32 bits a key | 28,973,296 | 32.29 | 2.55e-8 / 0 in 10^7 | 186 / 195 | yes | order checks catch some |
| **Golomb-Rice set** | 48 bits, b = 15, r = 25 | **24,117,533** | **26.88** | 2.55e-8 / 0 in 10^7 | 722 / 659 | yes | a bucket that does not decode to its end, or a count that differs; else silent |
| Golomb-Rice set | 44 bits | 20,528,641 | 22.88 | 4.08e-7 / 0 in 10^7 | 665 / 623 | yes | as above |
| Golomb-Rice set | 40 bits | 16,939,676 | 18.88 | 6.53e-6 / 6.7e-6 | 685 / 698 | yes | as above |
| Golomb-Rice set | n x 2^20 | 19,450,601 | 21.68 | 9.54e-7 / 7.0e-7 | 688 / 465 | yes | as above |
| Golomb-Rice set | n x 2^16 | 15,861,585 | 17.68 | 1.53e-5 / 1.47e-5 | 673 / 487 | yes | as above |
| Elias-Fano | 48 bits, L = 25 | 24,507,470 | 27.32 | 2.55e-8 / 0 in 10^7 | 212 / 96 | yes | counts of ones and zeros; a flip that keeps them is silent |
| Elias-Fano | n x 2^20 | 19,851,068 | 22.13 | 9.54e-7 / 7.0e-7 | 172 / 120 | yes | as above |
| binary fuse | 8 bits | 8,093,716 | 9.02 | 3.91e-3 / 3.92e-3 | 40 / 22 | only without `xorf`'s default features | none: any bytes are a filter, a change loses members silently |
| binary fuse | 16 bits | 16,187,412 | 18.04 | 1.53e-5 / 1.56e-5 | 44 / 27 | as above | none |
| binary fuse | 32 bits | 32,374,804 | 36.08 | 2.33e-10 / 0 in 10^7 | 46 / 28 | as above | none |
| minimal perfect hash (PtrHash, compact) + fingerprint | 16 / 20 / 24 bits | 16.28 / 19.87 / 23.46 M | 18.14 / 22.14 / 26.14 | 2^-k / as theory | 48 to 101 | **no** (a randomly seeded generator in its build) | none |
| standard ribbon (a pre-release crate) | 16 bits, w = 128 | 14.99 M | 16.71 | 2^-16 / as theory | 335 to 883 | yes | none |

The minimal perfect hash alone took 2.14 bits a key (compact) and 2.99
(default); Dillinger and Walzer (2021, arXiv:2103.02515) give standard
ribbon filters below 10 % and balanced ones below 1 % over `k` bits a key
-- literature, as the one ribbon crate is a pre-release that its own
README calls unfit for production. At 133,836 keys (15 characters and more)
the order is the same: the Golomb-Rice set over 48 bits 547,575 bytes,
Elias-Fano 555,499, the former format 797,500.

**Why the Golomb-Rice set**: at the rate of false matches the fingerprint
already has (48 bits), it is the smallest of all, 0.21 bits a key above the
fewest any format can have (26.67); it is deterministic and exact (no
false refusal of a listed password, by construction); it can be checked
whole -- every bucket must decode to fingerprints within it and end where
the next begins -- and, sealed by its SHA-256, a changed byte anywhere is
refused, where a fuse filter, a perfect hash or a ribbon accept any bytes
and lose members silently; and its lookup, a microsecond, is nothing beside
a login. The filters win only by accepting more false matches: at 16 bits
(1 in 65,536) a ribbon would be 15 MB, but a person would be told about
once in 65,536 new passwords that theirs is known from breaches when it is
not. Smaller universes of the same code (44 or 40 bits) save 15 or 30 % at
16 or 256 times the false matches; the fingerprint stays at 48 bits.

## The chosen format, measured

Built by `cargo test --release -p atomos-password-policy --test shipped --
--ignored` with `ATOMOS_PASSWORD_LISTS` naming the downloaded lists and
`ATOMOS_BLESS=1` (88.8 s for all three lists, single-threaded):

| List | Passwords | Bytes | Bits a password | The former format | False matches on real passwords no source holds |
| --- | ---: | ---: | ---: | ---: | --- |
| common | 500,463 | 1,932,083 | 30.9 | 2,264,008 | 0 of 2,706,686 |
| extensive | 7,177,785 | 24,248,645 | 27.0 | 28,973,296 (40,262,156 for all ten million) | 0 of 2,191,649 |
| extensive-standard | 133,836 | 551,711 | 33.0 | 797,500 | 0 of 123,955 |

The fewest bits any format can hold `n` of 2^48 fingerprints in is
log2(C(2^48, n)), about `n` (48 - log2 `n` + 1.44): 26.7 bits for the
extensive list, so its file is 1.3 % above that bound, buckets and header
included. Built twice, the bytes are the same (the test compares them).

Built again on atomos-build2 (64 cores) on 2026-12-23, as stage 3's
`mechanism` stage builds them (REQ-CI-607): the four lists of the record
fetched afresh from their addresses and each held to its SHA-256, then
the same test without `ATOMOS_BLESS`, which held every shipped file to
what its sources make, byte for byte, and passed -- 41.3 s, its largest
process at a peak of 1,546,052 KiB resident (1.5 GiB; Python's
`getrusage(RUSAGE_CHILDREN)`), which the job's allotment of 4 GiB holds.

Read and searched by the crate in a release build (the timing program of
the appendix, linked with the crate by path in a scratch package with the
workspace's release profile, five runs of a million lookups each, half
listed and half not, each lookup with its NFKC length check and SHA-256):

| List | Read and checked whole (SHA-256 and every code) | A lookup, median (min, max) |
| --- | ---: | ---: |
| common | 5.8 ms | 1,367 ns (1,336, 1,423) |
| extensive | 71.8 ms | 1,601 ns (1,449, 2,269) |
| extensive-standard | 1.5 ms | 491 ns (466, 505) |

A program linked with the crate carries only the list it calls: one that
calls `Blocklist::common()` alone is 2,231,448 bytes, one that calls
`Blocklist::extensive()` alone 24,548,008 (the release profile, stripped).

## What a false match means for a person

A false match refuses a password nobody ever chose as "known from
breaches": the person chooses another. It is a chance of the list's size
over 2^48 a password -- 1 in 560 million for the common list, 1 in 39
million for the extensive one, 1 in 2,100 million for the `atomos` tool's.
As the fingerprint depends on the password alone, building the list again
changes nobody's chance; a password judged clean is matched later only by
a password the list newly gains, about 1 in 280 million for every million
new entries. A person asked at login to change a password that was right
(decision 0270's amendment) is asked so by a false match that rarely. A
listed password is never let through: every source password a list can
hold is found on it (the build test checks each of them).

## Conclusion

The extensive list is 24.2 MB, from a plain-text source, with no change
to the fingerprint or its false-match rate; Identity carries it, the
`atomos` tool its 15-character part of 0.55 MB, every machine the common
list of 1.9 MB.

## Appendix: the programs

The coverage script:

```python
# Research only (not shipped): length and coverage of candidate sources.
import sys, unicodedata, collections
D = sys.argv[1]
def norm(b):
    s = b.decode('utf-8', 'replace')
    return unicodedata.normalize('NFKC', s)
def ok(s, lo):
    return lo <= len(s) <= 120 and not any(unicodedata.category(c) == 'Cc' for c in s)
def read_list(name):
    with open(f"{D}/{name}", 'rb') as f:
        return [norm(l.rstrip(b'\n').rstrip(b'\r')) for l in f]
pwdb = read_list('Pwdb_top-10000000.txt')
xato = read_list('xato-net-10-million-passwords.txt')
small = set(read_list('xato-net-10-million-passwords-1000000.txt')) | set(read_list('100k-most-used-passwords-NCSC.txt'))
print('pwdb lines', len(pwdb), 'distinct normal', len(set(pwdb)))
lens = collections.Counter(min(len(s), 121) for s in pwdb)
for lo in (8, 12, 15, 20):
    print(f'pwdb >= {lo}:', sum(1 for s in set(pwdb) if ok(s, lo)))
for lo in (8, 15):
    print(f'xato >= {lo}:', sum(1 for s in set(xato) if ok(s, lo)))
    u = {s for s in set(pwdb) | set(xato) | small if ok(s, lo)}
    print(f'union pwdb+xato+M6.28 >= {lo}:', len(u))
    print(f'M6.28 >= {lo}:', sum(1 for s in small if ok(s, lo)))
# RockYou accounts as held-out use, with counts.
ry = []
with open(f"{D}/rockyou-withcount.txt", 'rb') as f:
    for l in f:
        l = l.rstrip(b'\n').lstrip(b' ')
        c, _, p = l.partition(b' ')
        try: ry.append((int(c), norm(p)))
        except ValueError: pass
tot = sum(c for c, _ in ry)
print('rockyou accounts', tot, 'distinct', len(ry))
rank = {}
for i, s in enumerate(pwdb):
    rank.setdefault(s, i)
for lo in (1, 8, 15):
    sub = [(c, p) for c, p in ry if (len(p) >= lo)]
    st = sum(c for c, _ in sub)
    row = [f'rockyou accounts with >= {lo} chars: {st} ({st/tot:.1%})']
    for n in (100_000, 500_000, 1_000_000, 2_000_000, 5_000_000, 10_000_000):
        cov = sum(c for c, p in sub if rank.get(p, 1 << 40) < n)
        row.append(f'top{n//1000}k {cov/st:.1%}')
    cov = sum(c for c, p in sub if p in small)
    row.append(f'M6.28 {cov/st:.1%}')
    print('; '.join(row))
# distinct-password coverage of rockyou entries seen at least twice / 10 times
for k in (2, 10, 100):
    for lo in (8, 15):
        sub = [p for c, p in ry if c >= k and len(p) >= lo]
        print(f'rockyou passwords used >= {k}x, >= {lo} chars: {len(sub)}, in pwdb10M {sum(1 for p in sub if p in rank)/max(1,len(sub)):.1%}, in M6.28 {sum(1 for p in sub if p in small)/max(1,len(sub)):.1%}')
```

The timing program (`timing <Pwdb_top-10000000.txt>`):

```rust
use atomos_password_policy::blocklist::Blocklist;
use std::time::Instant;
fn main() {
    let path = std::env::args().nth(1).expect("a source list");
    let text = std::fs::read_to_string(path).expect("reads");
    let listed: Vec<&str> = text.lines().filter(|l| l.chars().count() >= 8 && l.chars().count() <= 120).take(500_000).collect();
    let unlisted: Vec<String> = (0..500_000).map(|i| format!("unlisted passphrase number {i}")).collect();
    for (name, read) in [("common", Blocklist::common as fn() -> _), ("extensive", Blocklist::extensive), ("extensive-standard", Blocklist::extensive_standard)] {
        let start = Instant::now();
        let list = read().expect("reads");
        let opened = start.elapsed();
        let mut runs = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let mut found = 0;
            for (a, b) in listed.iter().zip(&unlisted) {
                found += usize::from(list.contains(a)) + usize::from(list.contains(b));
            }
            runs.push((start.elapsed().as_nanos() as f64 / 1e6 / 1.0, found));
        }
        let mut ns: Vec<f64> = runs.iter().map(|(ms, _)| ms * 1e6 / 1_000_000.0).collect();
        ns.sort_by(f64::total_cmp);
        println!("{name}: n={} read+verify {:?}; lookup ns per query (median of 5 x 1M, incl. NFKC check+SHA-256): {:.0} (min {:.0}, max {:.0}); found {}", list.len(), opened, ns[2], ns[0], ns[4], runs[0].1);
    }
}
```
