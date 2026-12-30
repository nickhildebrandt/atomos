# 0079 -- A guest's vault key in two halves, and fencing by the standard means

**Date:** 2026-12-14 · **Status:** superseded; accepted 2026-12-14, by the
owner's voice (Q-430, Q-434, Q-435); not built (roadmap M11.14-M11.17) ·
**Supersedes:** the guest's openers held in its host's vault (roadmap
M11.11, the design of the owner's F44 of 2026-12-13), and the host factor
and the majority-lease fencing daemon of the cluster-secrets research ·
**Amends:** [0063](0063-one-machine-type.md) (a guest's vault opens by its
vTPM *and* the project's half) · **Research:** atomos-coordination
`research/vm-trust.md`, `research/cluster-secrets.md` (§4.3, §4.4, §4.7,
§4.14, §7) · **Paragraphs:** §12, §14 · **Not for routers** (the
coordinator, 2026-12-20, under the owner's F11; [decision
0128](0128-a-router-pair-shares-its-leases-through-kea.md)): a router is
always a machine of its own and never a KubeVirt guest of the project's
cluster, which depends on k3s by definition, so nothing here applies to a
router · **Superseded by:** reconciliation R-44 (2026-12-20, the owner's F8:
a guest of atomos's cluster is stateless; Ceph dropped; classical fencing
removed), recorded in
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
(2026-12-25: the VM sets; this record's PIN and confidential-VM
paragraphs restated there; since 2026-12-30, D-20261230-0009, no machine
has a start PIN) · **Amended by:**
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27 (`out-of-service`
on one administrator's signature); roadmap M3.99 (2026-12-29,
the coordinator's ruling 10 of 2026-12-27, coretech-r21: the planned
host service named `atomos-workload-secrets`)

> **Superseded 2026-12-20** (reconciliation R-44; the owner's voice
> decisions of 2026-12-18 and 2026-12-20, the high-availability research
> `stateless-ha.md`). Nothing below is built, and nothing of it will be;
> the text stays for the reasons it gives.
> - **The two halves go.** A guest of atomos's own cluster is stateless
>   (F8, "yes, all four", 2026-12-20 about 02:50): instances are replaced,
>   not updated in place; one image per kind of VM; the identity -- name
>   and key -- comes at start from an ephemeral vTPM key the node
>   certifies (Q-424); admission comes from the signed project
>   configuration (Q-484); the journal is shipped live (Q-439). No vTPM
>   state is replicated and no vault half is delivered as a Secret.
> - **Ceph is gone** (owner, 2026-12-18 about 18:00, confirmed by voice
>   2026-12-20 about 02:15): no vTPM state "replicated like the disk".
> - **Classical fencing is removed entirely** (owner, voice 2026-12-20
>   about 02:15): no medik8s, no BMC or STONITH (roadmap M11.16, M11.17
>   dropped). Singletons that must never run twice hold a Kubernetes
>   Lease through their own leader election; `atomos machine
>   out-of-service` with four eyes stays.
> - **A lost host's guests are not restarted elsewhere by themselves**
>   where they are role members (F3, the same night): the survivors carry
>   the service, and the member returns with its node or is rebuilt after
>   `out-of-service`. This amends Q-435 and F49.4.
> - Q-434 and Q-435 carry the same marks.

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912): `atomos machine out-of-service`
> stays, signed by one administrator who holds `full`, without four eyes.

> **Amended 2026-12-29** (roadmap M3.99; the coordinator's ruling 10 of
> 2026-12-27, coretech-r21): **the planned host service is named
> `atomos-workload-secrets`** -- its crate, unit and binary -- for what it
> does: a workload's Secrets in the cluster (Q-396). The name
> `atomos-secrets` stood one letter from `atomos-secret`, the crate of
> decision 0156's one secret type, and beside `atomos-secret-service` and
> `atomos-secret-patterns`; no crate, unit or binary of it was ever made.
> Where this record says `atomos-secrets`, read `atomos-workload-secrets`;
> nothing else changes, and the record stays superseded.

## Context

An atomos guest is the one machine type with a vTPM (decision 0063), and
its vault opens by that vTPM. A vTPM is a file: whoever copies a guest's
disk together with its vTPM state can start the copy anywhere and open the
vault, for good, and nobody can tell afterwards. The research weighed the
ways to close that: a key the host hands over at boot, a share the host
releases after attestation (a *host factor*, the guest-side twin of the
*neighbor factor* for servers), Kubernetes Secrets, a network-bound key
(Clevis and Tang, an in-cluster OpenBao), confidential VMs, and no
encryption at all.

On 2026-12-14 the owner dropped the neighbor factor for servers (Q-430:
servers do not vote for each other's disks) and, for guests, chose the way
the research called *way B*, "if that is sensible and technically the best".
A guest that loses its host must start elsewhere by itself (F49.4), which
needs fencing; the owner asked for "the best, the most stable, the
standard" there, and left the component to the builder.

## Decision

**A guest's vault key is derived from two halves, and neither opens
anything alone.**

- **Half A is sealed in the guest's vTPM**, under the guest's signed PCR
  policy (decision 0065), as every machine's vault is. The vTPM state is
  replicated on Ceph as the guest's disk is, so a guest restarted on
  another host finds the same state and needs no re-specialization.
- **Half B is a fixed random value per guest, held in the project vault.**
  `atomos-secrets` delivers it as a Kubernetes Secret, encrypted in etcd by
  `atomos-kms` through the KMS v2 interface. KubeVirt mounts that Secret
  into the guest as a small read-only disk, and only on the host that runs
  the guest's VMI.
- **`atomos-keyring` in the guest combines the halves**, through a key
  derivation of the cryptography policy (decision 0074), before any network
  socket opens. A disk with its vTPM state, copied off the cluster, opens
  nothing without half B; half B, read from etcd's ciphertext, opens
  nothing without half A.

This relaxes the ruling of 2026-12-13 that no secret enters a guest through
a Kubernetes channel -- **for half B alone**. The owner named four points
it must solve -- that no person can read the Secret, node fencing for high
availability, whether snapshots carry it, and the guest reading the disk.
The answers below are the builder's design, each held by a claim with a
breaker:

1. **No person reads the Secret.** RBAC grants no role `get`, `list` or
   `watch` on these Secrets, an admission policy admits only
   `atomos-secrets` to write them and only KubeVirt's controller to mount
   them, and every access is in the apiserver's audit log.
2. **Fencing for high availability**, below: the Secret reaches only the
   host that runs the guest, and a second host runs it only after the first
   is fenced.
3. **Snapshots and backups never carry half B.** A VM snapshot or a backup
   holds the disk alone; the vTPM state is never in a backup (as
   vm-trust.md has it); a restored guest is specialized again by its host
   (roadmap M11.11) and gets half B from the project vault anew.
4. **The guest reads the disk once.** `atomos-keyring` reads half B at
   boot from the read-only device, holds it in memory as every secret is
   held (no dump, no core file), and writes it nowhere; no service of the
   guest sees the device.

**Fencing is a watchdog on every host, plus power fencing through the BMC
where there is one** -- the practice of Proxmox VE's HA manager, VMware HA
and Pacemaker's SBD. The rule they share holds: another host takes a guest
over only after the old host is confirmed off by its BMC, or after its
lease and the watchdog's timeout have both run out. The component is
chosen from the established Kubernetes remediation stack -- medik8s'
Node Healthcheck with Self Node Remediation (watchdog-based, no BMC
needed) and Fence Agents Remediation (IPMI and Redfish) -- by a spike
against the pinned k3s (roadmap M11.16). **A guest whose host is lost is
restarted on another host by KubeVirt, by itself, once fencing confirms**
(F49.4).

**PIN.** atomos's own cluster starts its guests without a PIN: the
platform is trusted. *Struck 2026-12-30* (D-20261230-0009, the owner: no
machine has a start PIN; [0080](0080-physical-access-and-the-pin.md) as
amended): the PIN an image built for a foreign hypervisor offered here as
an option goes too, so no guest's start asks for one, on any hypervisor.

**Confidential VMs (AMD SEV-SNP, Intel TDX) are not supported** (Q-433): a
second root of trust (an SVSM or the platform's attestation), TDX absent
from Debian 13's kernel, limited live migration and no test hardware, for
weeks of work. A guest is never protected against the host that runs it,
and the documentation says so.

## Alternatives

- **The owner's F35 options (a) and (b)** as posed on 2026-12-13 --
  rejected by the owner.
- **The guest's openers in its host's vault** (F44's design, roadmap
  M11.11 as written): a host compromise yields every guest it ever
  prepared, and a restart elsewhere needs the openers on every host of the
  placement set.
- **A host factor over vsock** (vm-trust.md layer 1, cluster-secrets.md
  phase 2): the strongest against a copied disk, but a protocol, an early
  network and a responder of atomos's own, 11 to 14 days, dropped with the
  neighbor factor (Q-430).
- **atomos's own majority-lease fencing daemon** (`atomos-fence`, 13.5
  days with its model check): sound, but a mechanism of atomos's own where
  an established one exists; the owner asked for the standard.
- **Clevis and Tang, or OpenBao in the cluster**: a second secret system
  beside the vault (Q-350 rules out a vault service), and OpenBao cannot
  run in a guest that depends on it.
- **Confidential VMs**: above.

## Consequences

- A guest's disk and vTPM state can be replicated, snapshotted and moved
  freely; a leaked copy opens nothing without the project's half.
- The host that runs a guest sees both halves while it runs it. That is
  stated openly, as for every hypervisor without confidential computing.
- Two host services gain weight: `atomos-kms` (etcd's KMS v2 plugin) and
  `atomos-secrets` (the project vault's secrets as Kubernetes Secrets),
  both from the cluster-secrets design (roadmap M5.36, M5.37).
- High availability for guests rests on a watchdog on every host, and is
  faster and more certain with a BMC; a host without either cannot be
  fenced, and its guests wait for an administrator.
- Reversing it means a second way to open a guest's vault; half B's
  delivery could be removed without touching half A.
