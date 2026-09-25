# 0008 — What a gibibyte of Argon2 costs

**Date:** 2026-09-25
**Question:** [decision 0001](../decisions/0001-argon2-parameters.md) sets the
key derivation's budget at **about one second of wall clock**, with `m` as the
knob and `t` left at 3. It names 1 GiB as the target "subject to calibration".
Is it the right number?
**Answer:** **1.10 s.** The target stands, unchanged.

---

## What was measured

`Vault::create`, `Vault::written` and `Vault::open`, each of which derives the
opening key exactly once, at `m` = 1 GiB, `t` = 3, `p` = 4.

| | Release | Debug |
| --- | --- | --- |
| Create | **1.096 s** | 22.97 s |
| Write | **1.085 s** | 22.98 s |
| Open | **1.101 s** | 22.93 s |

The debug column is not a footnote. A derivation in an unoptimised build is
**twenty-one times** slower — which turned twelve tests of the vault into six
seconds and six tests of the command-line tool into a hundred.

That is fixed rather than worked around: `argon2` and `blake2` are compiled with
optimisation even in a debug build (`[profile.dev.package.*]` in the workspace
manifest). What is meant to be expensive is the *algorithm*, which is the
security parameter; our not having optimised it is not. The same twelve tests
now take half a second, and the tool's six take seven.

## Single-threaded, on purpose

`p` = 4 says the memory is filled in four lanes. Whether those lanes are
computed *at the same time* is a defender-side choice, and this project makes
the cheap one: `argon2`'s `parallel` feature is off, so the lanes are computed
in sequence.

The security parameter is unchanged by that — an attacker parallelises
regardless, which is what `p` is about. What changes is our own wall clock, and
therefore the `m` that fits the budget. With rayon the same second would buy
perhaps four times the memory, and the price is a thread pool in a crate that
[§5](../../CONTRIBUTING.md) says must stay small and independently auditable,
pulled into an unlock that happens during early boot on the smallest machine
this project supports.

So: one thread, and `m` calibrated for one thread. If that trade is ever
reopened, this is the number to beat.

## What this does not say

**Nothing about the smallest machine.** This was measured on the development
machine, and decision 0001's memory bound is a real constraint: a gibibyte has
to be *available* during early boot, not merely affordable in time. The number
to check on the smallest supported machine is whether 1 GiB can be allocated at
all — and if it cannot, the default drops to what can, down to the floor, with
the reason recorded beside it. That measurement needs hardware this project has
not been run on yet.

**Nothing about the floor.** 64 MiB is RFC 9106's second recommended option and
is a lower bound on security, not a performance number. It costs about 0.4 s in
debug and well under a tenth of that in release, which is what makes it usable
for the test suite.
