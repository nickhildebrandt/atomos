# 0377 -- VM sets: atomos's own virtual machines are stateless instances

**Date:** 2026-12-25 · **Status:** accepted; the owner's: only atomos
virtual machines, under the same rules and the same YAML as everything
else (2026-12-06), treated like pods (in writing, 2026-12-18 about 18:00)
and stateless (about 18:05), and by voice on 2026-12-20 F3 and F7 (about
02:15), F8 "yes, all four" (about 02:50), F6 (b) (about 03:00) and F9
(about 03:05); the KubeVirt objects, the identity's protocol and the
instance's state places the builder's (research `stateless-ha` §2, §4);
recorded 2026-12-25 (roadmap M5.121); amended 2026-12-26 (D-20261226-1644:
a volume never fails over by itself); amended 2026-12-30
(D-20261230-0009, the owner: no machine has a start PIN, an image on a
foreign hypervisor included); not built (roadmap M11.2, M11.4,
M11.6, M11.18, M11.19, M11.20) · **Supersedes:**
[0079](0079-a-guest-s-vault-key-in-two-halves.md) (a guest's vault key in
two halves and fencing by the standard means; its paragraphs on the PIN
and on confidential virtual machines are restated below) · **Amends:**
[0063](0063-one-machine-type.md) (the `vm` target's instance: a
containerDisk, no vault), [0078](0078-the-tpm-anchored-minimum-version.md)
(the minimum version moved out of an instance),
[0094](0094-one-state-model.md) (an instance keeps no place),
[0097](0097-the-velocity-brake.md) (no ledger in an instance),
[0098](0098-versions-pushed-without-a-management-server.md) (an instance is
replaced, never pushed to), Q-424, Q-439 and Q-484 (each for an instance)
· **Research:** atomos-coordination `research/stateless-ha.md` (§2, §3, §4,
§10 F3 and F6 to F9) · **Paragraphs:** §12, §14a

## Context

Decision 0063 made a virtual machine the one machine type: a disk with its
slots, a vTPM, firmware that enrols the project's keys, and a vault its
TPM opens. For a guest of atomos's own cluster, decision 0079 (2026-12-14)
then kept that machine whole across hosts: its disk and its vTPM's state
replicated on Ceph, its vault opened by a half sealed in that vTPM and a
half delivered from the project vault, and a watchdog and the BMC to
fence a lost host before KubeVirt restarted the guest elsewhere.

On 2026-12-18 the owner dropped Ceph and decided that virtual machines are
treated like pods -- "an immutable signed image, `replicas`, spread over
servers, a disruption budget, replacement on failure, and live migration
only for ephemeral state" -- and, at about 18:05, that "atomos VMs become
stateless too: identity issued at boot, journal shipped, vTPM per
instance" (both as the owner's answers of that evening are recorded). The
high-availability research worked it out (`stateless-ha.md` §2 to §4) and
measured it: a VirtualMachineInstanceReplicaSet replaced a lost instance
with no fencing, a VirtualMachine waited for its node, and a live
migration cost 3 to 4 seconds of failed connections where replacement with
two replicas cost a fraction of a second (§3). The owner answered its
questions by voice in the night of 2026-12-20 (§10).

## Decision

**1. A VM set is a workload of atomos's own cluster whose image is a
`vm` machine of the project**, in the same YAML and under the same rules
as a container workload, with no syntax for virtual machines alone (the
owner, 2026-12-06); the workload names the machine by `image: { machine:
<name> }` (the builder's spelling, stateless-ha §9; roadmap M11.2). Only atomos's
own images run as virtual machines. A VM set's instances are the "VM
instances" every amendment below speaks of. Three kinds of virtual
machine are none:

- **a router**, which is always a machine of its own on its own hardware
  or hypervisor and never a KubeVirt guest of the project's cluster (F11;
  the coordinator, 2026-12-20, on the review of decision
  [0128](0128-a-router-pair-shares-its-leases-through-kea.md); roadmap
  M11.2);
- **a build or a test machine**, which is thrown away after its job
  anyway (stateless-ha §4.1);
- **an atomos image on a foreign hypervisor** (Proxmox, VMware), which is a
  normal machine there, with its own disk, vault, backups and updates in
  place; only its output format differs (F9). What it keeps from the
  rules of virtual machines is the tuning for its hypervisor's virtual
  devices (Q-340). Its start asks for no PIN, as no machine's does
  ([0080](0080-physical-access-and-the-pin.md) as amended 2026-12-30,
  D-20261230-0009; the PIN where its place was `open`, Q-585, struck). A `vm`
  machine that no workload names is such an image (roadmap M11.2).

**2. Instances are replaced, never repaired in place** (the owner,
2026-12-18; F8: "instances are replaced, not updated in place").

- **An interchangeable set** is a VirtualMachineInstanceReplicaSet per
  image digest; a new digest is a rolling replacement under the set's
  disruption budget.
- **A set whose instances have a role each** (an ordinal member) is one
  generated VirtualMachine per ordinal, never moved by itself: it returns
  with its node, or is made anew after `atomos machine out-of-service`
  (F3).
- **No VirtualMachinePool** (its API is beta), **no KubeVirt volume
  migration** (F7: "no"; a guest's buffered reads stalled after it), and
  **live migration only for a single replica without a volume**
  (stateless-ha §2.3, §8.4).

The objects, spread, budgets and tolerations are roadmap M11.4's and
M5.12's.

**3. An instance keeps nothing durable.** What decision 0063 gave a
virtual machine with a disk becomes, in an instance (stateless-ha §4; F8):

| Item | A virtual machine with a disk (0063) | A VM set's instance |
| --- | --- | --- |
| Operating system | its image on its disk, A/B slots, verity | the same image as a containerDisk pinned by its digest; the writable overlay vanishes with the instance; slot B unused |
| Vault | sealed to its vTPM | **none**; its secrets fetched at start over mutual TLS with its identity, as a pod's are |
| Identity | its own, prepared by its host (Q-424), admitted at installation by a personal key (Q-484) | **born at start**: a key in its vTPM, certified by its node's issuer after a quote; the image generalized per workload; admitted by the signed configuration that names the workload |
| vTPM | persistent | **per instance**, made with it and gone with it, never backed up |
| Journal | kept on its pool | **volatile, shipped live** by `atomos-node` ([decision 0122](0122-the-journal-shipped-by-atomos-node.md); roadmap M7.48) |
| Pool and backups | its own | **none**; scratch in memory or on an ephemeral disk |
| Updates | pushed and switched A/B in the guest ([0098](0098-versions-pushed-without-a-management-server.md)) | **replaced**: a new digest is a new set of instances |

The owner's F8, all four "yes" (2026-12-20 about 02:50): instances are
replaced, not updated in place; "one image per VM kind, fully
customisable from the project; the identity (name, key) comes at start
from an ephemeral vTPM key certified by the node"; admission comes from
the signed project configuration; the journal is shipped live. And with
it: "the local sealed journal stays on every machine that has one; only
ephemeral cluster VMs rely on shipping alone" -- a machine's own journal
is unsealed since 2026-12-22 until sealing returns (Q-439 as amended; the
owner, 2026-12-23 07:20, D-20261223-0720-4: the newest systemd's sealing
tried first, atomos's own sealer only if it does not suffice; roadmap
M4.123); an instance's journal was never to be kept.

**4. The identity at start** (stateless-ha §4.2, the builder's protocol,
the TCG's enrolment as an attestation CA runs it): the instance makes an
attestation key and its own key in its ephemeral vTPM; over vsock its
node's issuer checks that the context ID is a VMI running on that node,
takes the vTPM's endorsement key from the certificate swtpm made for it,
binds the attestation key to it by credential activation, has the
instance's key certified by it and a quote over PCR 7 and PCR 11 signed
with the issuer's nonce, compares the quote with the PCRs predicted for
the workload's image digest (roadmap M11.10) and the digest with the
workload's minimum version, and only then issues the instance a
certificate, with what the signed configuration allows that workload.
The listener that faces the guests is a process of its own, unprivileged,
apart from the issuer that holds TPM rights. A vsock spike comes first
(roadmap M11.18). How a device is admitted and revoked is designed afresh
for all of atomos (the owner, 2026-12-24 01:23, D-20261224-0123); that an
instance is admitted by the signed configuration naming its workload is
his F8.

**5. An instance's acknowledged volume is a zvol** on its node's
encrypted pool, given to the guest as a virtio block device, with plain
ext4 in the guest -- no ZFS, mirror, parity or LUKS inside; its
redundancy is the host pool's, and its encryption the host's, ZFS's own
(F6 (b), the owner, 2026-12-20 about 03:00; virtiofs not taken, KubeVirt's
support being alpha), under a key the owner is yet to choose. **Proposed: departs from Q-397**
-- a random key of the volume's own, shared by its copies, in place of
Q-397's data key per device, since a raw-received copy keeps its source's
key (the replication review, `replication-review.md` §6.1, D5, and §3.3);
put to the owner as [Q-699](../QUESTIONS.md#settled). It is a class-C volume of decision
[0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md),
copied, moved as planned and started from a copy by command, never by
itself (D-20261226-1644), as decision
[0127](0127-volumes-replicated-by-atomos.md) says, and frozen through the
guest agent before the host's snapshot (the builder's detail; roadmap
M11.19).

**6. The state places of decision 0094, and the anchors of 0078 and
0097, in an instance** (stateless-ha §4.7):

- **The threat feeds** are scratch: fetched at start from the Management
  Server or the site's relay, and the instance reports ready only once
  they are loaded, so that it never serves without them.
- **The time service's place** is scratch: the clock is set again from
  sources that prove who they are, at every start.
- **The minimum version** moves out of the instance: the orchestrator
  deploys only digests at or above the workload's minimum, which the
  cluster's signed configuration holds, and the issuer refuses an identity
  to an image below it (point 4). An ephemeral vTPM carries no minimum.
- **The velocity brake** counts no act in an instance, which runs no
  updater: acts are counted where they take effect -- the orchestrator,
  the CA and the Management Server.
- **A router's DHCP leases** are no instance's: a router is never one
  (point 1).

**7. Secure Boot with the project's keys holds for instances too**
(Q-405). An instance of a replica set has no variable store of its own,
so roadmap M11.6's spike brings the project's keys to it, by a launcher
variant or the hook sidecar, and settles the firmware the instances boot,
from which M11.10 predicts PCR 7; if the keys cannot reach such
instances, a set is made of generated VirtualMachines with atomos's own
replacement (stateless-ha §2.2, §4.3).

**8. Restated from decision 0079.** **No PIN on atomos's own cluster**:
the platform is trusted ([Q-432](../QUESTIONS.md#settled), the owner,
2026-12-14), and an instance holds no vault to open; since 2026-12-30 no
machine has a start PIN, in the cluster or outside it (D-20261230-0009).
**Confidential virtual machines (AMD SEV-SNP, Intel TDX) are not
supported** (Q-433): an instance is never protected against the host that
runs it -- its host sees its memory -- and the documentation says so.

## Alternatives

- **Decision 0079's guest with a disk** -- the vTPM's state replicated
  with the disk, a second half of the vault key from the project vault,
  and fencing before a restart elsewhere: it needs Ceph, which is gone,
  and the fencing the owner removed (2026-12-20 about 02:15). Superseded.
- **Live migration as the way through maintenance and failure**: measured
  at 3 to 4 seconds of failed connections per move, where replacement
  with two replicas cost almost nothing (stateless-ha §3.2, §3.3); kept
  for a single replica without a volume.
- **VirtualMachinePool**: beta, and its members were not replaced after a
  node loss without the out-of-service taint (§3.5).
- **virtiofs onto a host dataset** for a volume (decided 2026-12-06 under
  "prototype and measure first"): KubeVirt's virtiofs volumes are alpha;
  F6 chose the zvol.
- **A host factor over vsock** for a guest's vault (cluster-secrets'
  second phase): dropped with the neighbor factor (Q-430), and an
  instance has no vault.

## Consequences

- A stolen or copied instance disk holds nothing but the signed, public
  system: an instance has no vault and no data of its own, and its
  acknowledged volume is the host pool's ciphertext.
- An instance's last journal entries not yet shipped are lost when it
  crashes; the manual is to say so (roadmap M7.48).
- Updating a VM set's image never touches a running instance; a minimum
  version that rises refuses identity to the old digest at its next
  start.
- The rows that change with it: M11.11 shrinks to the variable store, a
  per-node swtpm EK-certificate CA and the KubeVirt objects; M11.14 to
  M11.17 are dropped; M11.18 builds the identity at start, M11.19 the
  volume, M11.20 the stage-3 claims of node loss and drain.
- How the image's audit tells an instance's places, scratch by this
  decision, from a machine's places lost in memory -- which decision 0094
  asks to be acknowledged as `state-in-memory` -- is roadmap M11.2's to
  build (its note of 2026-12-25): an instance asks no acknowledgement for
  what it is decided to be.
