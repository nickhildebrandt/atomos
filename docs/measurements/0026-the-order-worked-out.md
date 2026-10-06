# 0026 — The order, worked out

**Date:** 2026-10-06
**Question:** With the order worked out from what each step reads and writes
([decision 0022](../decisions/0022-the-order-is-worked-out.md)) — every program
first, the cheap steps after, the SSH server and an account's keys split from
what an operator edits — what does an edit cost now, and what did it cost under
the modules' own order?
**Answer:** **A user's SSH key from 31 s to 1.3 s, the description from 29 s to
1.2 s, the package list from 33 s to 7.2 s, the machine's name from 4.1 s to
1.2 s.** A cold build is unchanged at 37 s, every edit that was already cheap
stays cheap, and a build that goes back to where it was serves everything from
the cache.

---

## Input

`examples/office-gateway.atomos.yaml` with `--test`, release binaries of
`3901259` (before) and of the change (after), each with a store of its own and
the downloads — the base image's blobs and Debian's packages — linked in from
the acceptance tests' shared directory, so that nothing was fetched but the
registry's and the archive's answers. Each binary built cold, then once with
nothing changed, then each edit followed by the edit undone. Before and after
alternated, twice.

## Results

The better of the two rounds, and the steps that ran:

| Edit | Before | After |
| --- | --- | --- |
| A cold build | 36.5 s, 18 steps | 37.3 s, 20 steps |
| Nothing | 1.09 s, 0 | 1.19 s, 0 |
| `system.hostname` | 4.01 s, 5 | 1.18 s, 9 |
| `system.timezone` | 1.18 s, 2 | 1.21 s, 4 |
| A user's key in `users[].ssh_keys` | 30.9 s, 16 | 1.27 s, 1 |
| The file `motd`, which a copy reads | 1.19 s, 1 | 1.21 s, 2 |
| `packages`, one package more | 33.0 s, 17 | 7.15 s, 12 |
| `description` | 29.3 s, 14 | 1.23 s, 8 |
| Each edit undone | 1.10–1.22 s, 0 | 1.13–1.20 s, 0 |

Three runs of the forty took five seconds longer than their neighbours with the
same steps from the cache, one before and two after; the registry's answer
about the tag is the one part of a warm build that waits on the network
([performance log](../planning/performance.md)), and the second round has each
of them at its usual time.

## Why

**More steps run, and they cost nothing.** After the change an edit to the
name runs nine steps rather than five, because every step that only writes
files comes after every program and the name sorts early among them. Together
those nine take as long as none: the difference between "nothing" and "the
name" is in the noise.

**What ran before was programs.** The key was part of the step that created the
account, early in the plan, and fourteen steps after it installed packages.
Now the key is a step of its own and the last one. The description is the
release file's, which the image's identity writes; it came before most of the
programs and now comes after all of them. The package list still runs two
programs — the packages and the SSH server, which sort after it — and the cheap
steps after them.

**A cold build is the same work.** Two more steps — the SSH server and the keys
split from their halves — and the same programs, in another order.

**The image is the same image.** A configuration built cold and the same
configuration after an edit and its undoing are one file
(`cmp`), and the merge tier's reproducibility check builds the gateway twice
under the new order and requires the same bytes.
