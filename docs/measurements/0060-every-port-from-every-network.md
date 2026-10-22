# 0060 — Every port, from every network

**Date:** 2026-10-22
**Question:** Round 14's security scan by default asks every TCP port of the
machine under test on each of its networks, from that network, and holds the
answer to what the ruleset opens there (`firewall:answers/<network>`). The
prober asks every claim again after each disturbance. What does a scan cost a
round, and how fast can it ask without losing what it asks?
**Answer:** **28 s a network at the prober's old rate of 5,000 ports a
second, 14 s at 15,000**: a machine that drops what it does not answer leaves
every port but its openings unanswered, and nmap asks each of those twice,
so the rate decides the time. At 15,000 a second both scans of the
containers' router found exactly its openings, as at 5,000.

---

## Input

The repository's `boxes` acceptance configuration -- a router with a public
uplink `wan` by DHCP and one network it serves, `office`; a forwarded
container port on `wan`, Caddy's sites and the served network's resolver,
DHCP and clock on `office` -- as the measurement copy of 0058 and 0059 has it,
with an operator's test that fails, so that the run keeps the prober's serial
log. Built by `atomos` from the working tree on `2a8ef9e` with the claim, and
without it.

## Hardware

An AMD Ryzen 7 PRO 8700G, 8 cores and 16 threads, 60 GiB, Linux
6.12.107+deb13-amd64; QEMU 10 with KVM, each machine 2 processors. The
prober runs Debian 13's nmap 7.95.

## Method

```text
printf 'measure-passphrase-boxes\n' | atomos test boxes.atomos.yaml --yes \
    --cache ../cache --leave-out disturbing
```

The prober's first round, from `TESTD probing` -- it stands on every wire
and waits for the machine -- to `TESTD probed summary`, in its serial log;
each scan is `nmap -n -Pn -sT -sU -p T:1-65535,U:<the UDP ports asked>
--max-retries 1 --min-rate <rate> --host-timeout 5m -oG -`, from the network's
namespace at the machine's address there.

## Raw numbers

| | The prober's first round |
| --- | ---: |
| Without the claim | 95.8 s |
| With it, at 5,000 ports a second | 152.1 s |
| With it, at 15,000 ports a second | 123.5 s |

Two scans, `wan` and `office`: 56.3 s at 5,000, 27.7 s at 15,000. The
rest of the round, 82 s, was what 0058's runs had: two `testssl.sh` audits,
61 s of it.

Both claims held at either rate: on `wan` the forwarded port; on `office`
TCP 22, 53, 80 and 443 and UDP 53, 67 and 123 -- nmap tells DHCP answering,
as dnsmasq answers its probe.

## What it decides

- **The scan asks at 15,000 ports a second**, each port twice: a probe lost
  to load is asked again, and on a wire between two machines on one host
  nothing else limits the rate. A scan is 14 s.
- **Every network is scanned in every round** of a run, as every claim is
  asked again after each disturbance: a machine of two networks pays 28 s a
  round, one of four about a minute.

## What is not measured here

A rate above 15,000, and the scan through a `WireGuard` tunnel, which the
vaulted machine's acceptance test asks of its network of the VPN's own.
