# 0024 — The name and the timezone late

**Date:** 2026-10-06
**Question:** With the copies last ([0023](0023-the-copies-last.md)), what do
the other edits an author makes most cost — the machine's name, its timezone, a
user's SSH key — and what do the name and the timezone cost once they come
after every step that installs a package (Q-106)?
**Answer:** **the timezone from 65.1 s to 1.3 s, the name from 72.7 s to
6.8 s; an SSH key stays at about a minute.** Two cold builds in the new order
are bit-identical.

---

## Input

`examples/office-gateway.atomos.yaml`, the release binary, a cache of its own on
this machine's `/home`, warm from a cold build in the same order. One field
changed per build and changed back between them; the swap was full, as in 0023.
The numbers before are 0023's machine and example, in the old order.

## Results

| Edit | Before | After | Steps run, of 18 |
| --- | --- | --- | --- |
| Nothing | 1.35-1.43 s | 1.38 s | 0 |
| `system.timezone` | 65.1 s | 1.30 s | 2 |
| `system.hostname` | 72.7 s | 6.82 s | 5 |
| A user's SSH key | 71.2 s | 58.7 s | 16 |

The name runs five steps rather than three because one before it reads it:
`serve the private network` answers for the machine's own name, so its inputs
change with it, and every step after a changed one runs again — the clock among
them, which installs a package. An SSH key belongs to the account, which every
step that installs a package still comes after, because `ssh` installs its
server and writes the keys in one step. Both are what the step graph of Q-106
is for: a step ordered by what it reads and what it costs rather than by the
module it belongs to.

Two cold builds in the new order, each into a cache of its own with the same
material, gave the same image byte for byte (SHA-256 `04fad33f7c7d6989…`).
