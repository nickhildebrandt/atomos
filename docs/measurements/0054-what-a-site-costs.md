# 0054 — What serving a page as a site costs a router

**Date:** 2026-10-20
**Question:** A service on a port is a site (Q-161): Caddy serves it on 443
with a certificate of the internal CA, and the machine opens its vault at boot
for the CA's root. What does that cost against the same page served on its
own port, opened as it is — in the image, at boot, in memory, in processor and
in the time a request takes?
**Answer:** **Sixteen megabytes of image, a second and a half of boot, forty
megabytes of memory, and three milliseconds for each new connection.** The
image grew by 15.9 MiB (Caddy, the libraries it depends on, the keyring). The
boot took 1.5 s longer, all of it the keyring deriving the vault's key; Caddy
itself was ready in 104 to 114 ms. Caddy held 39 MB at rest and 45 MB after
a thousand TLS connections, the keyring 9 MB. A request on a new connection
took 3.5 ms instead of 0.6 ms, 2.8 ms of it the TLS 1.3 handshake; a request
on a connection kept open took 0.4 ms, less than the plain page on a new one.
Caddy spent about 1.3 ms of processor per new connection.

---

## Input

Two images of one configuration, `opened` and `served`: a router with a
network it serves, `lan`, VLAN 10 at `192.168.10.1/24`, and one it joins by
DHCP and marks public, `wan`; SSH on `lan` for one account with `sudo`; and
one service, `wiki`, BusyBox's `httpd` on port 8080, reachable from `lan`.
`opened` says `proxied: false` beside the port, so the firewall opens 8080 on
`lan`. `served` says nothing, so the page is `wiki.office.example.com` on 443
through Caddy, and adds what that needs: `domain: office.example.com`, a vault
opened from the hypervisor's credential with the internal CA's root in it
(`atomos vault init`, `atomos vault ca`, the default cost), and the
`internal-certificate` warning acknowledged. Built by `atomos build` from the
tree of the change that brought sites, on `e490e3c`; Debian 13's Caddy
`2.6.2-12+deb13u1`. BusyBox serves nothing under `/srv`, so every answer is
its short `404` page, which is the same work for both.

## Hardware

QEMU 10 with KVM, one virtual machine of 2 GiB and two processors at a time,
on an AMD Ryzen 7 PRO 8700G with 60 GiB, Linux 6.12.107+deb13-amd64 on the
host and 6.12.113+deb13 on the guest. `lan` on a restricted user network with
SSH, 443, 80 and 8080 forwarded to it from the host's loopback; `wan` on QEMU's
user network. With 1 GiB, `served` does not start: the keyring is killed for
its memory while it derives the vault's key, and the machine halts — Q-245.

## Method

Each image booted three times as a snapshot. Twenty seconds after SSH
answered, on the router, `systemd-analyze`, the units' start times, and each
unit's `VmRSS` and processor time (`utime` and `stime` from
`/proc/<pid>/stat`, in hundredths of a second), and `MemAvailable`. Ten seconds
later, from the host, through the forwarded port and with `curl`: one request
to check the answer and, for `served`, the redirect on 80; 500 requests each on
a new connection, timed to the end of the TLS handshake (`time_appconnect`);
500 more, each on a new connection, timed whole (`time_total`); and 500 on one
connection kept open (`curl -K` with 500 URLs), each timed but the first.
BusyBox closes every connection after its answer, so `opened` has no figure
for the last. 150 seconds after the first reading, the same reading again.
Every latency includes QEMU's user network, alike for both.

## Raw numbers

| | `opened` | `served` |
| --- | ---: | ---: |
| Root filesystem | 187.8 MiB, 15,152 paths | 203.7 MiB, 15,297 paths |
| Boot image | 224.8 MiB | 240.7 MiB |
| Packages | 208 | 213: `caddy`, `libnss3`, `libnss3-tools`, `libnspr4`, `media-types` |
| Userspace boot, three runs | 2.23, 2.42, 2.30 s | 3.85, 3.79, 3.79 s |
| `atomos-keyring.service` started in | — | 1.55, 1.53, 1.53 s |
| `caddy.service` started in | — | 114, 104, 107 ms |
| `MemAvailable` at rest | 1,579, 1,559, 1,578 MB | 1,522, 1,543, 1,528 MB |
| `Shmem` (the root filesystem in memory) | 201 MB | 218 MB |
| Caddy `VmRSS`, at rest | — | 38.7, 38.6, 39.1 MB |
| Caddy `VmRSS`, after the requests | — | 45.2, 44.6, 45.1 MB |
| Caddy's processor time for the requests | — | 1.34, 1.34, 1.33 s |
| The keyring's `VmRSS`, at rest | — | 9.3 MB |
| BusyBox's `VmRSS` | 2.1 to 2.3 MB | 2.1 to 2.2 MB |

Per request, from the host, median and ninetieth percentile of 500, each run:

| | `opened` | `served` |
| --- | ---: | ---: |
| New connection, TLS handshake done | — | 2.79 / 3.16, 2.79 / 3.18, 2.82 / 3.25 ms |
| New connection, whole request | 0.57 / 0.70, 0.56 / 0.67, 0.62 / 0.80 ms | 3.51 / 3.91, 3.53 / 3.98, 3.54 / 4.03 ms |
| Connection kept open, each request | — | 0.41 / 0.46, 0.43 / 0.49, 0.41 / 0.45 ms |

The check answered `404` over HTTP/2 with the chain verified against
`ca-root.crt`, and 80 answered `308 Permanent Redirect` to
`https://wiki.office.example.com/`, on every run. One handshake in each run
of 500 took 35 to 39 ms, and one whole request 39 to 49 ms; in the last run
it was the 243rd, not the first, so a pause of the guest or of the host rather
than Caddy warming up — the next slowest handshake there took 3.8 ms.

## What it decides

- **A site is cheap enough to be the default**, as Q-161 has it: 40 MB of a
  router's memory for Caddy and the keyring together, 16 MB of image, and a
  handshake of three milliseconds that a browser makes once and keeps. What it
  buys is a page nobody on the network can read or change, under a name.
- **The second and a half of boot is the vault, not Caddy**: the keyring's
  derivation at the default cost, which a machine pays once per boot with or
  without a site. Q-245 asks whether that cost is right for a machine of a
  gibibyte, which cannot pay it at all.
- **Caddy needs no tuning here**: it is ready a tenth of a second after it
  starts, and grows by six megabytes over a thousand connections.
- **`libnss3-tools` comes with Debian's Caddy**, which it uses to install its
  root into a browser's store — what `skip_install_trust` turns off. It is a
  dependency of the package, and stays ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians));
  the [module's page](../modules/caddy.md) says so.

## What is not measured here

A page larger than BusyBox's `404`, where the encryption's cost per byte would
show; many clients at once, which the firewall's limit per client and Caddy's
own concurrency decide; and a certificate renewed while the machine runs,
which the internal issuer does every twelve hours — the long run of W12.
