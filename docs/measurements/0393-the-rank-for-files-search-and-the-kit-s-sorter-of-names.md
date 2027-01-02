# 0393 -- The rank for Files' search, and the kit's sorter of names

**Date:** 2026-12-25
**Question:** Two questions of the one order of names (decision 0205, item
5; roadmap M22.368):
1. Which rank should Files' search take when it moves to the one matching
   (M22.54): upstream's (`nautilus_query_matches_string`, which Files keeps
   until then, decision 0205 item 4), the one matching's contained rank, or
   its ranked fuzzy match, which the block's brief named?
2. What does the kit's sorter of names (`atomos_desktop_kit::order::names`)
   cost a long GTK list against `gtk::StringSorter`, which the lists had,
   and against a sorter that compares the names for every comparison?

**Answer:**
1. **The contained rank.** For what a person types to find a file -- the
   start of one of its words -- it puts the file higher than upstream's in
   1,233 of 3,000 trials and lower in 138 (mean reciprocal rank 0.192
   against 0.183); for three to five characters from anywhere in the name
   upstream's is slightly ahead (0.263 against 0.258). The fuzzy match finds
   11 and 21 times the names (a median of 2,419 against 218 for a word's
   start, 1,409 against 68 for characters from anywhere) and ranks the file
   lower than either (0.168 and 0.132): Files should not take it.
2. **About 1.5 to 2 times `gtk::StringSorter` in the C locale, a third
   of a comparing sorter.** 71,327 names sort in 108.5 ms by the kit's sorter, 70.5 ms by
   GTK's string sorter and 332.6 ms by a sorter that compares the names;
   50,000 in 81.3, 41.0 and 213.1 ms. The kit's sorter is GTK's string
   sorter over each name's collation key (`atomos_matching::collation_key`),
   made once for each item of a sort; the comparing sorter was the kit's
   first form, before this measurement.

## Setup

- **Hardware:** atomos-build13, an Azure build VM: 64 vCPU AMD EPYC 9V45,
  251 GiB; shared, load average 68 to 72 during the run (from `uptime`
  before, between and after the two measurements).
- **Locale:** `C.UTF-8`, which the desktop's test harness gives every
  test (`LANG`, so `LC_COLLATE` too): GTK's string sorter collated by the
  C locale's collation, the cheapest there is. A person's language -- the
  lists' collation before -- costs GTK's sorter more, so the kit's sorter
  stands nearer GTK's own than the figures say; its own cost does not
  depend on the locale.
- **Software:** Debian 13 (trixie), kernel 6.12.122+deb13-cloud-amd64;
  Rust 1.101.0; GTK 4.18 (Debian 13's); the tree of block onematching's
  first fix round, 2026-12-25.
- **Input:** the distinct file names beneath `/usr/share` and `/usr/lib` on
  the build VM, 71,327 of them: the program's own walk, which keeps a
  name once however often it occurs. Not committed: the VM's image makes
  it; another machine's `/usr` gives another corpus of the same kind.

## Command lines

Both harnesses are ignored tests, run in a release build on the build VM,
from a checkout of the block, as `bash -c '...'`, in one run:

```
cargo test --release --locked -p atomos-desktop-kit --test kit \
    -- --ignored --nocapture a_sort_of_many_names_by_each_sorter
cargo test --release --locked -p atomos-files-model --test search \
    -- --ignored --nocapture --test-threads 1 a_known_name_found_by_each_rank
```

- `a_sort_of_many_names_by_each_sorter` (`crates/atomos-desktop-kit/
  tests/kit.rs`): the names in an order of their own (a Fisher-Yates
  shuffle by a fixed xorshift generator), as `gtk::StringObject`s in a
  `gio::ListStore`; each sorter's time is the shortest of five
  `gtk::SortListModel::new` over the store, which sorts at once; the
  first 1,000, the first 50,000 and all names. `gtk::StringSorter::new`
  with its defaults (the Unicode collation of the C library's locale,
  ignoring case); a `gtk::CustomSorter` that evaluates the name's
  expression for both items of each comparison and compares them by
  `atomos_matching::compare_names`; the kit's sorter. The test then holds
  the kit's sorted list equal to the names sorted by `compare_names`.
- `a_known_name_found_by_each_rank` (`crates/atomos-files-model/tests/
  search.rs`; since Files' search went to the names index on 2026-12-31
  and upstream's rank with it, a run again measures the contained and the
  fuzzy rank alone): 3,000 trials of each kind, the same in every run (a fixed
  xorshift generator): a name chosen, and what is typed to find it --
  *prefix*: the first three to five letters of one of its words of three
  or more (a word a run of letters and digits, split where a lower-case
  letter is followed by an upper-case one); *substring*: three to five
  characters from anywhere in a name of five characters or more, without
  white space at either end. For
  each rank the position of the name among the names that rank finds:
  one more than those it ranks higher, or as high and before it in the
  one order of names, as a list shows them. Upstream's rank is
  `atomos_files_model::search::Query::rank` (Files' port of
  `nautilus_query_matches_string`); the contained rank and the fuzzy one
  are `atomos_matching::Pattern::contained` and `Pattern::fuzzy` of the
  name's `Candidate`, each `Match::rank`. A trial counts where all three
  find the name, and the harness holds that every one of the 3,000 of
  each kind did (it printed 3,000 for both).

## Results

### The sorters

| names | `gtk::StringSorter` | comparing sorter | kit's sorter |
| --- | --- | --- | --- |
| 1,000 | 0.7 ms | 2.0 ms | 1.1 ms |
| 50,000 | 41.0 ms | 213.1 ms | 81.3 ms |
| 71,327 | 70.5 ms | 332.6 ms | 108.5 ms |

An earlier run of the same harness on the same VM (load average about 70)
gave 0.8, 2.2, 1.3; 46.2, 206.3, 70.1; 62.8, 347.4, 120.2 ms. The kit's
sorter makes a collation key -- the name's four levels and its bytes,
written so that their order as bytes is the one order -- once for each
item, where GTK's string sorter makes the C library's collation key; the
comparing sorter reads both names and weighs them again for every
comparison, about 16 times for each item of 71,327 (log2 of 71,327).

### The ranks

| queries | rank | names found, median | MRR | first | top 10 | median position | 90th percentile |
| --- | --- | --- | --- | --- | --- | --- | --- |
| prefix | upstream | 218 | 0.1832 | 10.9 % | 33.1 % | 45 | 915 |
| prefix | contained | 218 | 0.1917 | 11.3 % | 34.5 % | 35 | 803 |
| prefix | fuzzy | 2,419 | 0.1682 | 9.4 % | 31.4 % | 43 | 827 |
| substring | upstream | 68 | 0.2633 | 17.3 % | 43.9 % | 17 | 512 |
| substring | contained | 68 | 0.2582 | 17.0 % | 43.3 % | 18 | 539 |
| substring | fuzzy | 1,409 | 0.1318 | 7.2 % | 24.7 % | 72 | 1,129 |

Against upstream's position, trial by trial: for a prefix the contained
rank is better in 1,233 and worse in 138, the fuzzy one better in 971 and
worse in 920; for a substring the contained rank is better in 263 and
worse in 542, the fuzzy one better in 233 and worse in 1,995. The two runs
gave the same figures (the trials and the corpus are the same), and so
did a third on atomos-build16 (71,327 names there too), after the
harness was made to hold that no trial is lost.

## Conclusion

- **M22.54** takes the one matching's contained rank for Files' search:
  better where a person types a word's start, 0.0051 below upstream's
  mean reciprocal rank elsewhere, and one rank with every other search of
  the desktop. Not the fuzzy match: it finds an order of magnitude more
  names and puts the one sought lower.
- **The kit's sorter** stays GTK's string sorter over collation keys: a
  list of 50,000 names sorts in about 80 ms, twice GTK's own; the
  comparing sorter held the main thread 200 to 350 ms for the same sort.
- Caveat: system file names, not a person's home; a home's names are
  fewer, longer and more often words.
