# 0078 — The first long run

**Date:** 2026-11-02
**Question:** The long run (Q-266) leaves a machine on the virtual clock to
itself for 45 minutes of the host's, its periods short, and asks every claim
again. How much of its own time passes, does what it renews renew, and does
every claim hold after?
**Answer:** **Two days of the router's in 47 minutes of the host's -- 61 to
1, twice measurement 0061's idle machine -- its intermediate renewed every 55
minutes of them, some fifty times, Caddy restarted with each.** Four claims
the prober asks over TLS did not hold after it: the router's certificates
were not yet valid by the prober's clock, two days behind the router's. Set
to the router's before it asks again, as a network keeps the time its
machine serves, every one of the 173 held again.

---

## Input

The router of `crates/atomos-cli/tests/fixtures/reached`: a site of the
instance's own CA behind Caddy, its intermediate issued by the keyring; its
vault made and its CA's root issued as the fixture's test does. Tested by
hand with `ATOMOS_TEST_CLOCK=virtual atomos test router.atomos.yaml`, every
disturbance but `time` and the breaking run left out: 173 claims.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; the owner's desktop beside
it. QEMU 10.0, the router on TCG on one host thread, the prober on KVM.

## Method

The router's own time read off its console's last kernel timestamp; each
renewal off systemd's lines, as the keyring asks it to restart Caddy, which
takes the new intermediate as it starts -- the keyring's own lines do not
reach the console. What each claim the prober asked said, off its console.

## Raw numbers

| | First run | Second | Third, the prober's clock set |
| --- | ---: | ---: | ---: |
| The host's time for the stretch | 46 min 51 s | 45 min | 45 min 42 s |
| The router's own time when asked again | 173,244 s (48 h) | 168,571 s (47 h) | not kept |
| Caddy restarted by a renewal by then | 52 | 51 | not kept |
| Claims held again after it | 169 of 173 | -- | 173 of 173 |

The second run asked the router for its clock and did not read the answer
-- `atomos test` looked for a line beginning with it, and the console's
lines begin with the kernel's time -- and stopped there. A run that passes
takes its machines' logs away with it, so the third's own time is not kept;
it lived the same 45 minutes as the second.

The four of the first run, each said by the prober: `sites:audited/wiki/from/lan`
and `sites:trusted/wiki/from/lan` -- "certificate is not yet valid; the
certificate is not valid before Nov 3 22:40:31 2026 GMT", a day after the
host's -- `time:nts/lan` and `time:nts_audited/lan` alike, of chrony's NTS
certificate.

## What it means

- **The long run renews what it is to renew**: an intermediate an hour long,
  renewed five minutes before it ends, some fifty times in a night's run --
  what a year renews once.
- **The world keeps the machine's time**: the prober, on KVM and the real
  clock, is set to the router's before it asks again (`clock`, on both
  daemons' lines); a certificate the machine issued by its own clock is
  asked by it.
- **An idle machine's time races further than 0061 found**: 61 to 1, where
  the keyring now wakes it every minute of its own.

## What is not measured here

What wakes an idle machine, and how much faster it could race; the other
periods the plan shortens -- the journal's retention, the leases -- and what
is claimed of them; a long run of every pairwise variant, one a night.
