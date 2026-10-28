# 0056 — What a container costs a machine, and what Debian adds to it

**Date:** 2026-10-22
**Question:** A `containers` block runs root's Podman on the machine, from
images the build baked into a store under `/usr` (Q-142, Q-259). What does
that cost in the image, at boot and in memory -- for the first container,
for each further one in ids of its own, and for a pod -- and does what
Debian installs and enables with Podman belong on the machine?
**Answer:** **Forty-seven megabytes of image and as much of memory for the
first container, a little under half a second of boot, and ten megabytes
of processes; each further one its image's compressed size again and its
own processes.** Before this measurement the first container cost 70.5 MB:
apt, left to choose, also installed the CNI plugins with `iptables`, which
Podman 5 does not run, and all of GnuPG, for a library that is satisfied by
`gpg` alone. **Naming `netavark` and `gpg` beside `podman` takes 23.7 MB off
the image and 23.1 MB off the memory at rest**, since the root filesystem is
held in memory. Debian also enabled Netavark's DHCP proxy, which started as
root at every boot and held 4.8 MB for thirty seconds for a kind of network
atomos never makes: **it is off**. A container starts in a quarter of a
second and is running 3.2 s after the kernel started. A further
container of the same image, in ids of its own, costs 2.6 MB of image and of
memory for its copy (Q-259) and shares no page with the other copy; a pod
costs 0.8 MB of store and 1.2 MB of processes.

---

## Input

Four images, `bare`, `one`, `four` and `podded`: a virtual machine with one
network, `lan`, joined by DHCP, and SSH on it for one account with `sudo`.
`one`, `four` and `podded` add a network of containers — written, as every
configuration was then, as a file of its own, before every machine was one of
a project (Q-271):

```text
name: one
target: vm

networks:
  - name: lan
    role: consumer
    address: dhcp
    port: pci-0000:00:10.0
    tagged: false
  - name: pods
    role: provider
    address: 10.88.0.1/24

dns:
  upstream: [9.9.9.9, 149.112.112.112]

containers:
  - name: box1
    image: docker.io/traefik/whoami@sha256:1699d99cb4b9acc17f74ca670b3d8d0b7ba27c948b3445f0593b58ebece92f04
    network: pods
```

-- and the resolver a network the machine runs needs, `dnsmasq`, so that the
cost of the first container is the cost of a machine with containers. `one`
runs one container, `box1`; `four` runs four of the same image, `box1` to
`box4`, each alone on the network and so each in a range of ids of its own;
`podded` runs `box1` in a pod, `boxes`, on the network instead. Four
`whoami` in one pod would all ask for port 80 in the pod's one network
namespace, so the pod has one. None of them is on a port: what is measured
is what runs, not Caddy in front of it ([0054](0054-what-a-site-costs.md)
measured that).

Built by `atomos build` from the tree of the change that brought containers,
on `90d49cb`, twice: as it was, and with `netavark` and `gpg` named and the
DHCP proxy off. Debian 13's `podman` `5.4.2+ds1-2+b2`, `netavark`
`1.14.0-2`, `conmon` `2.1.12-4`, `crun` `1.21-1`, `catatonit`
`0.2.1-2+b14`; Traefik's `whoami`, one static Go program, by digest.

## Hardware

QEMU 10 with KVM, one virtual machine of 2 GiB and two processors at a time,
on an AMD Ryzen 7 PRO 8700G with 60 GiB, Linux 6.12.107+deb13-amd64 on the
host. The machine's disk a snapshot (`snapshot=on`), its card on QEMU's user
network, restricted, with SSH forwarded from the host's loopback.

## Method

Each image booted twice, the four in turn and then again. Twenty seconds
after SSH answered, as `ada`:

```sh
systemd-analyze
systemd-analyze blame --no-pager | head -25
grep -E "^(MemTotal|MemFree|MemAvailable|Shmem):" /proc/meminfo
sudo podman ps --all --format '{{.Names}} {{.Status}}'
systemctl show <each unit of a container, pod and network> \
  -p ActiveEnterTimestampMonotonic -p MemoryCurrent
# the proportional set size of every process, summed by name
sudo sh -c 'for p in /proc/[0-9]*; do c=$(cat $p/comm); s=$(awk "/^Pss:/{print \$2}" $p/smaps_rollup); echo "$c $s"; done'
df -k /var/lib/containers/storage /run
# three times, two seconds apart
sudo systemctl restart box1.service
```

and `/proc/meminfo` again after the restarts. What the DHCP proxy is, and
whether it stays, was asked once more of `one` as first built, a minute
after SSH answered: `pgrep -ax netavark`, its `/proc/<pid>/cgroup`,
`journalctl -b -u netavark-dhcp-proxy.service`, and the links in
`/etc/systemd/system`. What each package installs is Debian's
`Installed-Size` of the `.deb` the build fetched, `dpkg-deb -f`.

## Raw numbers

As first built, apt choosing:

| | `bare` | `one` | `four` | `podded` |
| --- | ---: | ---: | ---: | ---: |
| Disk image | 232.5 MB | 303.0 MB | 310.7 MB | 303.0 MB |
| Packages | 190 | 234 | 234 | 234 |
| Userspace boot | 1.958, 1.982 s | 2.389, 2.449 s | 2.532, 2.433 s | 2.665, 2.586 s |
| `MemAvailable` at rest | 1,582, 1,607 MB | 1,514, 1,508 MB | 1,465, 1,468 MB | 1,479, 1,483 MB |
| `Shmem` at rest | 197.0 MB | 266.1 MB | 274.0 MB | 267.0 MB |
| `netavark`, summed proportional set size | -- | 4.8, 4.9 MB | 4.8, 4.9 MB | 4.9, 5.1 MB |

The 44 packages `one` adds, by `Installed-Size`, 182.7 MiB together:
`podman` 83.6, `containernetworking-plugins` 53.7, `netavark` 16.9,
`gnupg-l10n` 4.9, `bind9-libs` 3.6, `iptables` 2.3, `crun` 2.0,
`libgcrypt20` 2.0, `libxml2` 1.9, `gpg` 1.6, `dnsmasq-base` 1.1, and 33 under
1 MiB each. `containernetworking-plugins` and `netavark` both provide
`container-network-stack`, which `golang-github-containers-common` depends
on; `podman` depends on `netavark` by name, and apt took both.
`libgpgme11t64` depends on `gnupg | gpg`, and apt took `gnupg`, with
`gpg-agent`, `dirmngr`, `gpgsm`, `pinentry-curses` and `gnupg-l10n`.
`bind9-dnsutils` and the libraries it needs, and `dnsmasq`, are the
resolver's.

The DHCP proxy: `/usr/lib/podman/netavark dhcp-proxy -a 30`, in
`netavark-dhcp-proxy.service`, which Debian links into `default.target`, and
its socket, `/run/podman/nv-proxy.sock`, into `sockets.target`. Started at
2.49 s, it said `timeout met: exiting after 30 secs of inactivity` at
32.52 s; the socket stays, and starts it again for whoever connects.

With `netavark` and `gpg` named and the DHCP proxy off:

| | `bare` | `one` | `four` | `podded` |
| --- | ---: | ---: | ---: | ---: |
| Disk image | 232.5 MB | 279.4 MB | 287.1 MB | 279.4 MB |
| Packages | 190 | 224 | 224 | 224 |
| Userspace boot | 1.958, 1.987 s | 2.383, 2.421 s | 2.450, 2.430 s | 2.613, 2.575 s |
| Each container's unit active, after the kernel started | -- | 3.148, 3.156 s | 3.161 to 3.209 s | 3.366, 3.338 s |
| The pod's unit active | -- | -- | -- | 3.269, 3.257 s |
| `MemAvailable` at rest | 1,607, 1,608 MB | 1,526, 1,540 MB | 1,512, 1,473 MB | 1,507, 1,517 MB |
| `Shmem` at rest | 197.0 MB | 243.0 MB | 250.9 MB | 243.9 MB |
| `whoami`, summed proportional set size | -- | 6.9 MB | 27.5 MB, 4 processes | 6.9 MB |
| `conmon` | -- | 0.9 MB | 2.2 MB, 4 processes | 1.3 MB, 2 processes |
| `catatonit`, the pod's own container | -- | -- | -- | 0.7 MB |
| `dnsmasq`, the resolver | -- | 2.5 MB | 2.5 MB | 2.5 MB |
| `netavark` | -- | none | none | none |
| Podman's own store, in memory | -- | 172 KiB | 276 KiB | 964 KiB |
| A container's unit, `MemoryCurrent` | -- | 21.0, 20.9 MB | 9.5 to 19.5 MB | 9.0, 9.1 MB |
| `systemctl restart box1.service` | -- | 218 to 258 ms | 209 to 246 ms | 207 to 231 ms |

The ten packages gone: `containernetworking-plugins`, `iptables`,
`libip4tc2`, `libip6tc2`, `gnupg`, `gnupg-l10n`, `gpg-agent`, `dirmngr`,
`gpgsm`, `pinentry-curses` -- 64.2 MiB installed. Podman holds no process
at rest: there is no daemon, each container is its `conmon` and its
program. The first container's unit counts the page cache of what Podman
read starting it; the others found most of it there. In `bare`,
`NetworkManager-wait-online.service` is not among the 25 slowest units; with
a network the machine runs, it took 161 to 183 ms.

### What a restart costs a site

Found by an acceptance test that failed once under the gate's load and not
alone: a pod on a port, stopped and started again as its site's breaker does,
and Caddy answering `502` for longer than the claim waits, saying
`dial tcp 10.88.0.210:80: i/o timeout`. Podman gives a container's interface
a hardware address of its own at every start; the machine remembers the one it
last reached an address at, and keeps it -- as reachable for 15 to 45 seconds
after it last heard from it -- unless the new container's announcement reaches
it first. On a router like `served` of [0054](0054-what-a-site-costs.md), with
the pod `wiki` of the acceptance test behind Caddy and the announcement taken
out of the race -- the old hardware address written back as reachable right
after each start (`ip neigh replace`), as a missed announcement leaves it --
asked through Caddy once a second:

| The pod's hardware address | Until the site answered again | Caddy's `i/o timeout`s |
| --- | ---: | ---: |
| Podman's, new at every start | 37, 37, 36, 56 s | 14 in the last round |
| `02:00` and its address's four octets | 1, 0, 0 s | none |

Without the old address written back, 25 stops and starts in a row on a
quiet machine were each answered at the first asking, either way: what the
gate's load changed was only whether the announcement arrived in time.

## What it decides

- **`netavark` and `gpg` are named** beside `podman` and `catatonit`
  ([the module](../modules/containers.md)): apt then takes what Podman runs
  and nothing it would only satisfy a dependency with. The image is 23.7 MB
  smaller, and the memory at rest 23.1 MB, as the root filesystem is in
  memory; ten packages fewer are ten fewer to update. Naming one
  alternative of a dependency is Debian's own way of choosing it, not a
  change to a package ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)).
- **Netavark's DHCP proxy is off**, its service and its socket taken out of
  their targets: it gives addresses on a macvlan network that takes them by
  DHCP, and a network atomos makes is a bridge whose addresses are written.
  A root program at every boot and a socket that starts it again are what
  §12 is there to leave out; `containers:no_dhcp_proxy` asks that both stay
  off.
- **A container is worth its cost in memory**: beside its image in the root
  filesystem, its program and 0.55 to 0.9 MB of `conmon`. Podman runs
  nothing between containers.
- **A copy per range stays** (Q-259): each further container of an image in
  ids of its own costs the image's compressed size again, in the image and
  in memory -- 2.6 MB for `whoami` -- and its program's pages are its own,
  as the copies are different files. For a small image that is less than
  what mapping ids at every start would cost; for an image of hundreds of
  megabytes run in several ranges, the remedy a configuration has is a pod,
  whose containers share its range and its copy. Writing identical files
  once in the squashfs would take the second copy off the image and off
  the memory the root filesystem holds, not off the page cache: the writer's
  question, not the module's -- answered since:
  [0057](0057-files-stored-once.md) stores them once.
- **A pod costs little**: its own container, `catatonit`, 0.7 MB, and its
  `conmon`, 0.5 MB, and the image Podman builds for it, 0.8 MB of its
  in-memory store; its containers start after it, 0.2 s later at boot.
- **A container's hardware address is its address's**, `02:00` and the four
  octets, as Docker's is under its own prefix: the same at every start, so a
  site is answered again as soon as its container is, whether the machine
  heard the container announce itself or not; `containers:address` asks it.
- **A container starts in a quarter of a second**, and at boot is running
  0.4 s after the machine would otherwise be up -- of which the resolver
  and the wait for the network the machine runs are part.

## What is not measured here

An image of hundreds of megabytes, where the copy per range and the page
cache it fills are the cost; many containers at once, where `conmon` and
the store in memory add up; and a container on a port, which is a site
through Caddy ([0054](0054-what-a-site-costs.md)) -- each the long run's of
W12.
