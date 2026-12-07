# containers

**Superseded ([round 16](../planning/round-16.md), [decision 0047](../decisions/0047-k3s-and-the-cluster-stack.md)):** k3s replaces Podman entirely, and only on
the machines that need containers. This page says what is built until it does.

## Summary

Images from a registry, run by root's Podman (Q-142, Q-175,
[master prompt §16](../planning/master-prompt.md)): each container alone on a
container network, or several in a pod, as the configuration declares them.
**Nothing is fetched at boot**: the build fetches each image, folds its layers
into one tree and bakes it into the machine's image, in a store Podman reads
beside its own ([the plan](../planning/containers.md)). Podman's generator,
Quadlet, makes the units at boot from the files the build writes (§16); a
drop-in of atomos's lays the baseline over each (Q-218).

A container on a port is reached as an app is (Q-161): a **site**, served by
[`caddy`](caddy.md) as `<name>.<domain>` on 443 to the networks it names, 80
redirecting there -- proxying to the container at its address on its network,
which the machine is on. A pod is reached the same way, on its port: its
containers share one network namespace, reach each other on the loopback, and
are reached as one.

What the build writes:

- **Podman**, from Debian -- `podman` and `catatonit`, which runs a pod's own
  container, Podman building its image from it where the pod first starts;
  and `netavark` and `gpg` by name, so that apt takes what Podman runs and
  not what it would also satisfy a dependency with: the CNI plugins with
  `iptables`, which Podman 5 does not run, and all of GnuPG, for checking
  the signature of a pull no machine makes
  ([measured](../measurements/0056-what-a-container-costs.md)).
- **Netavark's DHCP proxy off**, its service and its socket taken out of the
  targets Debian enables them in: it gives addresses on a macvlan network
  that takes them by DHCP, and every network here is a bridge whose
  addresses are written. Left on, it started as root at every boot and left
  a socket to start it again.
- **The store**, `/usr/lib/containers/storage`: each image, as Podman's
  overlay driver lays out a store, its layers folded into one (Q-177) and its
  files written once for each range of ids a container runs it in, recorded
  so (Q-259) -- where `containers-storage.conf(5)` puts its example of a store
  Podman reads beside its own. The build's summary says how much of the root
  filesystem it takes, which the machine holds in memory: the images' files
  stored once however many ranges hold them
  ([the summary](../cli.md)).
- **`/etc/containers/storage.conf`**: Podman's store of the containers it runs
  at `/var/lib/containers/storage`, in memory -- a tmpfs of half the memory at
  most, mounted by a unit of atomos's -- and the baked store beside it,
  read-only. Debian's own file, under `/usr/share/containers`, is left as it
  is.
- **`/etc/containers/containers.conf.d/50-atomos.conf`**: no firewall of
  Podman's -- `firewall_driver = "none"`, every rule in atomos's one ruleset
  (Q-176) -- Podman's own default network moved to `192.0.2.0/24`, out of the
  way of the networks the configuration declares (Podman holds a network that
  overlaps it to be taken), and what every container says and every event
  in the journal — `log_driver = "journald"`, which is Podman's own default
  only where it finds systemd, said so that it is checked.
- **A Quadlet file for each container network, pod and container**, under
  `/etc/containers/systemd/`:
  - `<network>.network`: a bridge of the network's name -- the interface the
    firewall and the resolver know it by -- the machine's address on it the
    gateway, and no resolver of Podman's;
  - `<pod>.pod`: the pod at its address, and at the hardware address that
    gives -- `02:00` and the address's four octets, so its own and the same
    at every start: the machine remembers the hardware address it last
    reached an address at, and one made anew at each start left it sending
    to the old for up to a minute where it missed the new one's announcement,
    Caddy answering 502
    ([measured](../measurements/0056-what-a-container-costs.md#what-a-restart-costs-a-site))
    -- asking the machine's resolver, in its range of ids;
  - `<container>.container`: the container from its image by name, `Pull=never`
    -- the image is baked in, and a name Podman did not find is a store that is
    wrong, not one to mend from a registry -- at its address and the hardware
    address it gives, or in its pod,
    asking the machine's resolver, in its range of ids, `NoNewPrivileges`,
    `Restart=always`, wanted by `multi-user.target`; for one that uses a
    database, the server's socket directory mounted read-only -- connecting
    writes nothing to it -- what it is told of its databases as an app is,
    `DATABASE_URL`, `PGHOST`, `PGUSER` and `PGDATABASE`, and the unit that
    declares the roles wanted and waited for.
- **An account for each container that uses a database** (Q-262), named
  after it, with the id it runs as: the first of its range, and the one its
  image's configuration says it runs as -- `User`, a number or a name the
  image's own `/etc/passwd` gives one, root where it says none. No home, no
  shell, no way in: PostgreSQL's `peer` asks the machine whose an id is, and
  this is the answer, the role of the container's name, which the
  [`postgres`](postgres.md) module declares as it does an app's.
- **`/etc/tmpfiles.d/atomos-containers.conf`**: Podman's run directories, and
  what its storage records of whether the kernel id-maps an overlay's lower
  layer -- no -- said before it asks. The baked store is read through the
  machine's root, an overlay, which no id-mapped mount takes; asked, Podman
  finds that a tmpfs takes one, id-maps the store's layer for each container
  and fails to mount it. Told no, it runs each container from the copy
  already in the container's range. A file of Podman's own, which the module's
  oracle holds to each Podman version.
- **`/etc/modules-load.d/atomos-containers.conf`**: `bridge` and `veth`,
  loaded at boot, so that no container's unit loads a module.
- **A drop-in for each container's unit and each pod's**, the baseline and
  what Podman was measured to need ([below](#hardening)).

## Parameters

| Field | What it decides |
| --- | --- |
| `containers[].name` | The container: its unit, `<name>.service`, its journal identifier and Podman's name for it. As an app's name: 1 to 64 characters of `a-z`, `0-9` and `-`, a letter first, and no unit atomos runs. One name is one app's, one container's or one pod's |
| `containers[].image` | Its image, as a registry names it: `docker.io/library/redis:7-alpine`, `ghcr.io/owner/name@sha256:<64 digits>`. A tag is asked what it names at every build, as the base image's is; a digest names one image for good, and a build that holds it asks nothing (Q-260). Docker Hub is `docker.io`, and a name of one part there is `library/`'s |
| `containers[].network` | The container network it joins. Exactly one of this and `pod` |
| `containers[].pod` | The pod it is in, which joins a network for it. A container in a pod says nothing of how it is reached: that is the pod's |
| `containers[].address` | Its address on its network. Left out, it is derived from its name: the same at every build, never the machine's, and two names that pick one are refused, naming both |
| `containers[].port` | The port it listens on: a site's, which Caddy proxies to at the container's address |
| `containers[].proxied` | `false`: its port opened as it is, not a site -- forwarded to it by the [firewall](firewall.md) from each network it is reached from, at the machine's address there (Q-219). On those networks the port is the container's: one the machine answers on there itself -- SSH, the resolver, Caddy for a site or Let's Encrypt -- or an app or another container is reached on, is refused |
| `containers[].certificate` | Whose certificate its site is served with, as an app's |
| `containers[].reachable_from` | The networks that may reach its site, as an app's |
| `containers[].writable` | `true`: its root may be written (Q-261), for an image that writes there. Read-only where nothing says, with memory of its own at `/tmp`, `/run` and `/var/tmp`; `true` weakens the machine, and builds only acknowledged with a reason ([`writable-container-root`](../warnings/writable-container-root.md)) |
| `containers[].databases` | The databases of the machine's PostgreSQL it uses, each a `name` the `postgres` block declares and an `access` -- `write`, the default, or `read` -- as an app's (Q-262). It reaches them as the role of its name: no account the machine has already, and not `postgres` |
| `pods[].name` | The pod: its unit, `<name>-pod.service`, and Podman's name for it |
| `pods[].network`, `address`, `port`, `proxied`, `certificate`, `reachable_from` | As a container's, for the pod's containers together |
| `exposure.containers`, `exposure.pods` | The containers in no pod, and the pods, the internet reaches, as `exposure.apps` names apps |

**A container network** is one a container or a pod joins: in the project,
a network with its `range` and nothing else -- no `vlan`, `dhcp`, `wlan` or
WireGuard, not `public`, and not in `192.0.2.0/24`, where Podman's own
default network is -- and in the file of the machine that runs the
containers, `role: provider`, its address the range's first host unless
written. No wire carries it and
NetworkManager has no profile of it: Podman makes its bridge when a container
on it first starts. The machine's resolver and clock answer on it as on any
network it runs.

**Ids** (Q-259): each container in no pod, and each pod, runs in a user
namespace of its own, its ids a range of 65,536 of the machine's -- a block its
name picks among some 28,000 in the range systemd leaves to containers,
`0x00080000` to `0x6FFFFFFF`. Two names that pick one block are refused,
naming both: rename one. A pod's containers are in the pod's range.

## Prerequisites

- **A container network** for each container or pod, declared in the
  project and provided by the machine, as above.
- **A `domain`, and a vault with the internal CA's root**, for a container or
  a pod on a port that is a site, as an app on a port is; not for one whose
  port is forwarded, `proxied: false`.
- **The image's registry, while the machine is built**: its tag is asked at
  every build. A build that holds what a digest names asks nothing.
- It declares [`apt`](apt.md) and [`systemd-unit`](systemd-unit.md), the
  conventions it writes through.

## Declared ports

None of the module's own. A site is opened as an app's is: TCP 443 and 80 on
each network any site may be reached from, by the [firewall](firewall.md); a
site's own port is reached on its container network alone -- by Caddy, and by
what is on that network. A port forwarded, `proxied: false`, is the
firewall's too: what arrives for the machine on it, on a network the
container is reached from, is translated to the container's address, and only
what was translated passes to it. A route from a container network, under
`firewall.routes`, is a route like any other network's: the way a container
reaches anything beyond the machine — claimed as any route is, and closed
where no route opens it, both ways, and asked from where a test stands on
the network as a container does ([the firewall's claims](firewall.md#tests)).

## Hardening

Each unit Podman's generator makes for a container or a pod is given a drop-in
of atomos's, `90-atomos-hardening.conf`, laying the baseline over it as
[`systemd-unit`](systemd-unit.md) lays it over a package's daemon (Q-091,
Q-218). What Podman needs beyond it was **measured**: in one boot, each
directive of the baseline was laid alone over the generator's unit and the
container started afresh; and, under the whole drop-in, each grant was taken
away in turn. What stopped the container is what is lifted or granted, each
with the reason the runtime gave:

| Lifted | Because |
| --- | --- |
| `RestrictNamespaces` | a container is the namespaces Podman makes for it |
| `ProtectControlGroups` | Podman makes each container a control group of its own, below the unit's |
| `ProtectKernelTunables` | the runtime sets the container's own sysctls, `ping_group_range` among them |
| `ProcSubset` | the runtime reads `/proc/sys/kernel/cap_last_cap`, which a `/proc` of processes alone does not have |
| `ProtectKernelLogs` | a container's `/proc` is mounted anew, which the kernel refuses in a user namespace where anything of `/proc` is hidden, as `/proc/kmsg` is |
| `ProtectHostname` | the runtime gives the container its own hostname |
| `TemporaryFileSystem` | Podman's locks are in `/dev/shm`, shared by every Podman on the machine: one of the unit's own would have two Podmans hold one lock each -- found by the breaking run, whose `podman` commands waited forever on a pod a unit's Podman had locked in its own |
| `MemoryDenyWriteExecute` | not needed by Podman -- measured -- and lifted all the same: it would bind every program in every image, which is somebody else's software, a runtime that compiles while it runs among them |

Granted: `CAP_SYS_ADMIN`, `CAP_CHOWN`, `CAP_SETUID`, `CAP_SETGID`,
`CAP_DAC_OVERRIDE`, `CAP_NET_ADMIN` and `CAP_SYS_PTRACE` -- binding the
container's network namespace from `/proc/<pid>/ns/net` -- each measured; and
the set Podman gives every container, which a program in an image may need in
its own user namespace: `CAP_SYS_CHROOT`, `CAP_SETPCAP`, `CAP_SETFCAP`,
`CAP_FOWNER`, `CAP_FSETID`, `CAP_KILL`, `CAP_NET_BIND_SERVICE`. A container
needed neither `CAP_MKNOD` nor `CAP_NET_RAW` nor `CAP_AUDIT_WRITE`. System
calls beyond `@system-service`: `@mount` and `@privileged`, each measured;
`@keyring` was not needed. Socket families: `AF_UNIX`, `AF_INET`, `AF_NETLINK`,
each measured, and `AF_INET6`, which a program in an image may listen on.
Writable: `/var/lib/containers`; `/run`, where the generator's unit has Podman
write the container's id, to a file that must not be there before it starts;
and `/var/tmp`, where the runtime makes the mount point it lays the container's
root out on.

Kept, and measured to hold: `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `ProtectProc=invisible`,
`ProtectKernelModules` -- the network's modules are loaded at boot --
`ProtectClock`, `RestrictSUIDSGID`, `RemoveIPC`, `RestrictRealtime`,
`LockPersonality`, native system calls alone, `UMask=0077`,
`PrivateDevices` and `DevicePolicy=closed`.

`systemd-analyze security` scores a container's unit 5.9 and a pod's 5.7,
under a ceiling of 6.2: root's Podman mounting the container's file systems,
making its namespaces and its network, which no confinement of the unit takes
away. The container itself is Podman's to confine: its own user namespace,
`NoNewPrivileges`, Podman's capabilities and its seccomp profile -- and its
root read-only (Q-261), `ReadOnly=true`, where it does not say `writable:
true`: Podman then mounts memory of its own at `/tmp`, `/run` and `/var/tmp`,
and nothing that runs in it can change the programs it runs.

## Cut to atomos

**Checked:** 2026-10-22

What was read: Podman 5.4's [`podman-systemd.unit(5)`](https://docs.podman.io/en/v5.4.2/markdown/podman-systemd.unit.5.html)
-- the Quadlet keys -- and `containers-storage.conf(5)`,
`containers.conf(5)`; and the store, measured by writing one by hand and
taking parts away ([the plan](../planning/containers.md)).

- **Security**: nothing fetched at boot, no pull ever (`Pull=never`); each
  container in a user namespace of its own, its ids a fixed range that no
  other meets; no firewall of Podman's, so no rule but atomos's; the units
  under the baseline, loosened only where measured; no port of a container's
  reached but by Caddy, as a site, and by its own network.
- **Stability**: the images are the machine's image's, the same at every
  boot; a tag that moved is an image the next build bakes; Podman's own store
  is in memory and holds nothing it fetched.
- **Speed**: an image's files are read from the image's squashfs as the root
  is, and a container's layer laid on them without a copy -- measured: no id
  mapping and no copy of the image per container (Q-259). A first container
  costs 47 MB of image and as much of memory, Podman's packages most of it,
  and 0.4 s of boot; each further one its program and 0.55 MB of `conmon`
  ([measured](../measurements/0056-what-a-container-costs.md)). An image's
  copy for a further range of ids costs its metadata alone in the image and
  in the memory at rest, as the squashfs stores files with the same contents
  once, and its files' pages in the page cache when they are read
  ([measured](../measurements/0057-files-stored-once.md)).

## Tests

| Claim | Level | What is asked |
| --- | --- | --- |
| `containers:runs/<name>` | L3 | Podman says the container runs. Broken by stopping its unit |
| `containers:journal/<name>` | L2 | Podman started it with the `journald` log driver: what it prints is in the journal (§12d), under its name. Not broken: another driver is another start |
| `containers:read_only/<name>` | L3 | Where it does not say `writable: true`: Podman started it with its root read-only (Q-261). Broken by its unit's file told otherwise and the container started again |
| `containers:baked/<name>` | L3 | It runs from its image by name, which Podman lists as read-only: the baked store's. Not broken: the store is under `/usr`, and a container from another image is another unit |
| `containers:fetched_nothing` | L3 | Podman's own store holds no image but the one it builds itself for a pod's own container, from `catatonit`. Broken by importing an image into it |
| `containers:no_dhcp_proxy` | L3 | Netavark's DHCP proxy, which Debian enables, is neither enabled nor running, nor the socket that would start it. Broken by starting the socket |
| `containers:in_pod/<name>` | L3 | A container in a pod is in its pod |
| `pods:runs/<name>` | L3 | The pod's own container runs, which holds its namespaces. Broken by stopping its unit |
| `containers:address/<name>` | L3 | A container in no pod, or a pod's own container, is at its address on its network, and at the hardware address the address gives |
| `containers:resolver/<name>` | L3 | It asks the machine's resolver, at the machine's address on its network |
| `containers:ids/<name>` | L3 | Its root is the first id of its range, as its processes' `uid_map` says (Q-259) |
| `containers:bridge/<network>` | L3 | The network's bridge has the machine's address on it. Broken by taking the address away |
| `containers:reachable/<name>/from/<network>` | L4 | A site's 443 answers from each network it names, and the public one where the exposure block names it; a forwarded port, its own port, at the machine's address there |
| `containers:closed/<name>/from/<network>` | L4 | And from a network no site may be reached from, 443 does not; nor a forwarded port from a network it is not reached from, where nothing else is reached on it |
| `sites:…/<name>` | L3, L4 | Each claim of a site's ([`caddy`](caddy.md)) |
| `hardening:confined/<name>.service`, `hardening:confined/<pod>-pod.service` | L3 | The unit, under its drop-in, scores under 6.2 |
| `containers:known_as/<name>` | L3 | A container that uses a database runs as the id of the machine's account of its name. Broken by moving the account to another id |
| `containers:given/<name>` | L3 | Its process's environment holds what it is told of its databases. Broken by changing its Quadlet file and starting it again |
| `postgres:connects/<name>/<database>`, `postgres:writes/…`, `postgres:reads/…` | L4, L3 | As an app's ([`postgres`](postgres.md)): the socket seen in the container, under its process's root, `/proc/<pid>/root/run/postgresql`, and the database reached there as the container's account -- its id, which the server's `peer` names its role. Root looks under the root: the account may not, as the container's process changed its ids to start |

The module's tests: the store's unit tests (`src/containers.rs`), which hold
what each record says and where; its oracle,
`quadlet_makes_units_systemd_scores_under_their_ceiling`
(`tests/containers.rs`), which hands the Quadlet files to Podman's own
generator; and the virtual machine of
`a_machine_runs_its_containers_from_the_images_its_build_baked`, which runs
each container from the store the build wrote. The golden copies are
`tests/golden/containers/`.

## Pitfalls

**A container's port opened as it is** -- `proxied: false` -- is forwarded
from each network it is reached from: on those networks, the port is no
longer the machine's. A port the machine answers on there is refused, as is
one an app or another container is reached on there; on another network it is
the other's, and nothing is claimed closed there. TCP alone, as an app's
port. The container sees the client's own address: the machine translates
where a connection goes, not where it came from.

**An image that writes to its root fails at its first write** (Q-261): its
journal says `Read-only file system`, with the path. Somewhere a tmpfs serves
-- `/tmp`, `/run`, `/var/tmp` -- it writes; anywhere else it needs `writable:
true`, acknowledged.

**A container network in `192.0.2.0/24`** is refused: Podman's own default
network is there.

**The claims ask a pod through `podman ps --filter pod=<name>`**, which lists
its own container: written while each unit had a `/dev/shm` of its own,
`podman pod ps` waited on a lock nobody would give back.

**An image whose files are owned past id 65535** is refused at build: a
container's range is 65,536 ids. So is one that runs as such an id.

**A container that uses a database reaches it as the id its image says it
runs as.** A program that changes to another id after it starts -- a server
started as root that hands its workers to `www-data` -- connects as that one,
which no account names, and is refused by the server; so are two containers
of one pod that run as one id, at build, as PostgreSQL could not tell them
apart (Q-262).

## Example

```yaml
# boxes.atomos.yaml
target: vm

vault:
  unlock: hypervisor

acknowledge:
  - warning: internal-certificate
    because: the office's devices are given ca-root.crt

dns:
  upstream: [9.9.9.9, 149.112.112.112]

networks:
  - name: private
    role: provider
  - name: pods
    role: provider
  - name: external
    role: consumer
    address: dhcp

containers:
  - name: whoami
    image: docker.io/traefik/whoami:v1.10
    network: pods
    port: 80
    reachable_from: [private]
  - name: wikiweb
    image: docker.io/traefik/whoami:v1.10
    pod: wiki

pods:
  - name: wiki
    network: pods
    port: 80
    reachable_from: [private]
```

## See also

- [The plan](../planning/containers.md), with what was measured of the store.
- [`caddy`](caddy.md), which serves each site.
- [`apps`](apps.md), the programs a machine runs as units of atomos's own.
