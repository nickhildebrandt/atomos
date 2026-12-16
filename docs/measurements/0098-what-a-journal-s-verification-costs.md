# 0098 — What a journal's verification costs

**Date:** 2026-12-16
**Question:** An epoch of the sealing key is a minute, not journald's fifteen
(`atomos_vault::sealing::INTERVAL`), and the argument for it rested on the
cost of verifying the epochs: "under a millisecond each, ninety days in about
two minutes". That was measured on `journalctl --verify`. Decision 0095 put
atomos's own verifier in its place. What does atomos's verifier take for an
epoch, for a file, and for its master key, and does the minute still hold?
**Answer:** **An epoch costs about 5 us: one squaring modulo the 1536-bit
`n`, the epoch's key and a MAC.** Ninety days of one-minute epochs (129,600)
therefore take under a second. **A file journald put away (49,632 bytes of
objects) costs about 145 us whole**: the read, the walk, every check, the
seek to its first epoch and the HMAC of every sealed byte. At that cost per
byte, 4 GiB of journal files take about 13 s. The master key, derived once
per command from the seed, takes about 22 ms. `journalctl --verify` took
59 ms per file, most of it starting the process. **The minute holds by a wide
margin.** Even an epoch of a second would cost under a minute over ninety
days. What still argues against a shorter epoch is the 64-byte tag journald
writes for each epoch in which something was written, not the verification.

---

## Input and hardware

AMD Ryzen 7 PRO 8700G (Zen 4, 8 cores, 16 threads), 60 GB of memory, Linux
6.12.121+deb13-amd64, rustc 1.100.1 (20ddd0171 2026-11-25), OpenSSL as
linked by `openssl-sys` 0.9 on Debian 13. The repository at `ff118f0f` with
the fix round of review 2026-12-16 on it.

The machine was under other load: the load average was 24 on 16 threads
throughout, and the runs were at `nice -n 19`. **The numbers are upper
bounds.**

The file is `crates/atomos-testkit/data/journal/archived.journal`. journald
sealed and put it away: 8 entries, 8 tags, 49,632 bytes of objects in a
524,288-byte file. The key is the fixtures' verification key
(`atomos_testkit::sealed::VERIFICATION_KEY`).

## Method

`crates/atomos-vault/tests/journal.rs`,
`what_an_epoch_and_a_file_cost_the_verifier`:

```
nice -n 19 cargo test --release -p atomos-vault --all-features --test journal \
    what_an_epoch -- --ignored --nocapture
```

- **Master key:** `VerificationKey::verifier()`, once. It derives the
  1536-bit modulus's primes from the seed, as `FSPRG_GenMK` does.
- **Epoch:** 20,000 rounds of `State::evolve`, `State::key` and an HMAC-SHA-256
  of 64 bytes under `policy::JOURNAL_SEAL`. That is what every epoch between
  two tags costs, sealed or not. The verifier evolves the state forward for up
  to `EVOLVED_AHEAD` epochs and seeks beyond that.
- **File:** 500 rounds of `Verifier::judged` on the file. Each round starts
  from a fresh state, so each includes a seek.
- **journalctl, for comparison:** 50 runs of `journalctl --verify
  --file=<copy> --verify-key=<the fixtures' key>`, timed by the shell,
  journalctl 257.13-1~deb13u1.

## Raw numbers

| Run | Master key | Epoch | File (49,632 bytes) | 90 days of 1-min epochs | 4 GiB at the file's cost a byte |
|-----|-----------:|------:|--------------------:|------------------------:|--------------------------------:|
| 1 | 25.9 ms | 5.97 us | 148.7 us | 0.8 s | 12.9 s |
| 2 | 22.1 ms | 5.13 us | 204.0 us | 0.7 s | 17.7 s |
| 3 | 21.7 ms | 5.13 us | 144.2 us | 0.7 s | 12.5 s |
| 4 | 21.6 ms | 5.36 us | 143.5 us | 0.7 s | 12.4 s |

journalctl: 59.2 ms per file, 50 runs, process start included.

## Conclusion

The argument for the one-minute epoch stands, and the cost it carries is
smaller than it said. The comment on `INTERVAL` and
`docs/modules/journal.md` now cite this measurement instead of journalctl's.

The 4 GiB figure scales a small file's cost per byte. That includes the
fixed costs (a seek, the header), so a large file costs less per byte. What a
4 GiB copy needs is mostly memory, because a file is read whole: 128 MiB at
the most for a file journald sizes itself (decision 0095, residual risks).
