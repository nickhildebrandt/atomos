# 0374 -- The instance channel: vsock to the node, an unprivileged listener apart from the issuer, canonical frames

**Date:** 2026-12-25 · **Status:** proposed (lane vmidentity1, roadmap
M11.18 part 1) · **Rests on:** the owner's F8 (2026-12-20: a VM instance's identity is a key born in its
ephemeral vTPM, certified by its node at start), research stateless-ha
section 4.2, Q-497 (one job and least privilege for each program),
[0082](0082-no-compatibility-before-1-0.md) as amended by Q-535 (no format
number), [0125](0125-atomos-syscall.md) (the kernel's calls in
`atomos-syscall`), [0217](0217-atomos-system-settings-and-its-page-to-service-map.md)
(system services speak Varlink; the owner's rule of 2026-12-20,
D-20261220-2252), [0136](0136-varlink-synchronous-for-the-network-manager-s-model.md)
(Varlink in `atomos-varlink`), [0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(an interface's and its socket's names) · **Supersedes for VM-set instances:** research
vm-trust's V9 ("atomos never trusts an EK certificate swtpm's local CA
made"), as stateless-ha section 4.2 and roadmap M11.11's change of
2026-12-20 already did, with the finding (d) below on what that CA is ·
**Crates:** `atomos-instance-channel`, `atomos-instance-listener`,
`atomos-syscall` (`AF_VSOCK`) · **Amended 2026-12-30:** the build VMs' channel goes with roadmap M15.42, dropped; the holder's stays (the owner's D-20261230-0055-4; decision 0056 as amended 2026-12-30)

## Context

A virtual machine instance of atomos's own cluster holds no durable
state. At its start it proves to its node's issuer that its keys live in
its vTPM, by the TCG's enrolment (stateless-ha section 4.2): its endorsement
key's certificate and attestation key's public area, the issuer's
`TPM2_MakeCredential` challenge with two nonces, the activated secret with
`TPM2_Certify` of the instance key and `TPM2_Quote` over PCR 7 and 11, the
certificates or a refusal. The channel must reach the node with no IP
network and no address configuration, name the instance by something it
cannot forge, and keep what reads a guest's bytes away from what holds the
node's rights. Before the row, research asked for a spike: whether a host
service can take guest-initiated vsock connections beside KubeVirt's own
use of vsock, and whether the context ID can be trusted for attribution.

## The spike (2026-12-25, atomos-build13)

One Debian 13 node (L2, kernel 6.12.122, KVM) with a single-server k3s
v1.37.4+k3s1 and KubeVirt v1.10.0, the stateless-ha lab's versions; two
Debian 13 VMIs (`quay.io/containerdisks/debian:13-20261217-2695`) with
`autoattachVSOCK: true` and `tpm: {}`; a listener on the node, unprivileged,
on vsock port 1024. The scripts and the whole log are kept with the lane's
report (`vmidentity1-spike/run2.log`).

| | Question | Answer, as recorded |
| --- | --- | --- |
| (a) | Does a host listener take guest-initiated connections beside KubeVirt's own vsock use? | Yes. KubeVirt holds no vsock socket on the host (`ss --vsock` before and after); its own use is host to guest: its `vsock` subresource, opened by the cluster's administrator while the test ran, reached the guest's port 1025 from host context ID 2 (`101 Switching Protocols`), and the guest, hearing it, connected to the node's listener, which took the connection. |
| (b) | Is the peer's context ID the VMI's, another VMI's different, a caller of the node told apart? | Yes. The kernel reported 2145716117 for VMI a and 4153838201 for VMI b on every connection -- each its `status.VSOCKCID` -- while each guest claimed 99 in its message. A process of the node itself appeared as context ID 1, whether it connected to context ID 1 or to the host's own, 2. KubeVirt's context IDs are large and unordered, not 3, 4, ...: an instance's is learnt from the API, never guessed. |
| (c) | Does a pod's `socket(AF_VSOCK)` fail? | Under `RuntimeDefault`: `EPERM` (the seccomp filter, `Seccomp: 2`). Unconfined and with no profile -- the stock k3s kubelet has `seccompDefault: false` -- `EACCES` with `Seccomp: 0`: a security module refused it, not seccomp; which one was not proven in the run. atomos's kubelet must keep `seccompDefault: true` (vm-trust's V7); the second wall is not to be relied on. |
| (d) | Does virt-launcher's swtpm make an EK certificate, under which CA, and can a per-node CA be put there? | It makes one: swtpm 0.8.0 in virt-launcher writes an RSA EK certificate (1055 bytes, NV index 0x01c00002) and a platform certificate, both issued by `CN=swtpm-localca`, subject `CN=default_<vmi>:<vmi uid>`, EKU "Endorsement Key Certificate". The CA is swtpm's local CA (`/etc/swtpm-localca.conf`: `/var/lib/swtpm-localca`) made inside each launcher pod, unreadable from outside its process; KubeVirt offers no setting for it. **So there is no node's CA to check against as KubeVirt ships it:** each launcher makes its own. A per-node CA needs the launcher's `swtpm-localca` configuration and signing key replaced (M11.11's half), or the issuer reads the CA certificate from that VMI's launcher through the node, never from the guest. This changes part 2's check "the EK certificate chains to the node's swtpm CA"; it is reported before part 2 builds on it. |
| (e) | Is the guest's virtio vsock transport up before `basic.target`? | A unit `After=sysinit.target`, `Before=basic.target` connected at its first attempt in both guests, about 0.3 s before `basic.target`. A unit ordered only after `systemd-udevd.service` raced the transport: `vmw_vsock_virtio_transport` was not yet loaded, the guest's own context ID still 1, and 20 and 27 connections went to the loopback and were reset for 1.5 and 2.3 s. The requester (part 2) orders itself after `sysinit.target` and the module's load (`modprobe@vmw_vsock_virtio_transport.service`), never after udev alone. |

Also observed: a port below 1024 is refused to an unprivileged bind
(`EACCES`, port 700); a guest's source port is any of 2^32 (1009506530,
460733298), so nothing is learnt from it; KubeVirt's virt-handler is the
host end of every connection into a guest.

## Decision

1. **Transport.** `AF_VSOCK`, stream sockets. The instance connects to the
   host, context ID 2, at **port 640** (`atomos_instance_channel::PORT`):
   below 1024, so that only a process holding `CAP_NET_BIND_SERVICE` binds
   it -- systemd, which hands the socket over (`ListenStream=vsock::640`) --
   and never an unprivileged program of the node. No IP network, no
   address configuration, nothing in the instance's image that differs per
   node.
2. **Attribution by the kernel alone.** The listener names an instance by
   the context ID the host's kernel wrote at `accept` (`accept_from`,
   `atomos-syscall`); no message carries a context ID, so nothing an
   instance says can name another. A peer whose context ID is 0, 1, 2 or
   `VMADDR_CID_ANY` is no instance and is closed unread
   (`is_instance`). vsock knows no network namespace (spike (b), (c)):
   the issuer checks the context ID against a VMI running on its own node
   (part 2), since context IDs are unique only on a node. A call that
   names an instance is the listener's word, so the issuer takes it from
   the listener alone: its socket admits the listener's unit and no other
   process of the node (part 2 -- the peer's credentials and unit read at
   `accept`, as atomos-peer does, the listener running as a user of the
   moment), and it checks `is_instance` again on the instance a call
   names.
3. **The listener apart from the issuer** (Q-497; stateless-ha section
   4.2): `atomos-instance-listener` is the one process of the node that
   reads a guest's bytes. It runs as a user of the moment, with no device
   (`PrivateDevices=yes`, `DevicePolicy=closed`, no `DeviceAllow`), no
   capability, no socket it can make but a Unix socket
   (`RestrictAddressFamilies=AF_UNIX`: the vsock socket is systemd's,
   handed over, which the filter does not reach, so that no vsock
   connection of its own is open to it; `PrivateNetwork=yes`) and
   none of the cluster's credentials in its view (`InaccessiblePaths=` of
   k3s's, the kubelet's and the container runtime's). It reads each
   request whole as a frame of the channel, refusing anything else before
   the issuer sees it, asks the issuer for it over the issuer's Varlink
   interface (item 5) as from the context ID, and hands the issuer's
   reply back as the channel's answer, held to the frame's bounds. One
   connection carries at
   most two requests, an instance has one connection answered at once, the
   node sixteen, and a connection's whole exchange ends within 30 s,
   however slowly a guest trickles its bytes.
4. **The wire format** (`atomos-instance-channel`), after cluster-secrets'
   precedent (every field `u16 length || bytes`, integers big-endian): a
   frame is the format's name, `atomos-instance` (15 bytes), its kind (one
   byte), its body's length (two bytes) and the body -- the kind's fields
   in their one order, each field of bytes 1 to its bound long, a nonce 32
   bytes, a count or a reason one. The kinds: Enrolment (1) and Proof (2)
   from the instance; Challenge (17), Issued (18) and Refusal (19) from
   the node, each the issuer's answer. Each
   kind's body is bounded by its fields' bounds, which the TPM's
   structures set (a public area, an attestation and a signature 1024
   bytes, a certificate 4096, a credential 132, an encrypted secret 512, a
   chain four certificates). **Canonical:** every message has exactly one
   frame, and whatever is read as a message is that frame byte for byte;
   two frames that differ are two messages. **No version number** (0082 as
   amended by Q-535): a frame without the format's name is refused as no
   frame of it, a former form among them.
5. **Two hops, each in its own encoding.** The hop between the instance
   and the node is the frames' (item 4): the wire across the virtual
   machine's border, which a guest that may be hostile writes, read by one
   reader that the fuzz target holds (`read_instance_frames`) -- no
   system service's interface, and nothing on it a Varlink peer reads.
   The hop from the listener to the issuer is a call between two system
   services of the node, and speaks Varlink with `atomos-varlink`, as
   every system service of atomos does (0217: "Lower-level system
   services use Varlink only", the owner, 2026-12-20, typed); nothing in
   it needs an exception to that rule. The interface is
   `de.ts13.atomos.InstanceIssuer` (its description in
   `atomos-instance-channel/data/`, its socket
   `/run/atomos-issuer/de.ts13.atomos.InstanceIssuer`, 0319): `Enrol` and
   `Prove`, each naming the instance by its context ID (`instance`) and
   answered with the challenge or the certificates, and the error
   `Refused` with its reason. The TPM's structures travel in it in
   standard base64, padded, on one line (RFC 4648 section 4), and the
   interface states each one's bound. The listener takes a reply as an
   answer of the channel only where each field is base64 as the interface
   writes it (encoded again and compared), within its frame's bound, and
   the reply names no parameter beyond its method's; any other reply, an
   error other than `Refused` among them, ends the exchange with nothing
   handed to the instance. It connects to the issuer without waiting -- an
   issuer whose queue is full is not reached, never waited for, since
   `atomos-varlink`'s `Client::connect` connects in blocking mode -- and
   hands the connection to `atomos-varlink`'s client (`Client::over`),
   every call's send and its reply each within what is left of the
   exchange's deadline.
6. **The TPM's structures travel as the TPM wrote them.** The format and
   the interface bound them; the issuer reads their content (part 2) --
   the listener never does.

## Considered

- **The channel's framing for the hop to the issuer too**, the frame the
  guest sent handed on with its context ID: one encoding and one reader
  of the same bytes, where Varlink adds base64 inside JSON. Refused: the
  hop is one between two system services of the node, which speak
  Varlink (0217), and nothing here needs an exception to that rule (the
  coordinator's ruling, 2026-12-25, on the first review of this record).
  The second reader is small and bounded: base64 written once, read and
  compared, each field held to the frame's bound before an answer is
  made.

## Consequences

- Part 2 (vmidentity) builds the guest's requester on these frames and
  the issuer serving `de.ts13.atomos.InstanceIssuer` with its checks; its
  check of the EK certificate starts from finding (d), its requester's
  order from (e); its socket admits the listener alone (decision item 2).
  Part 2 carries as well what part 1 left (roadmap M11.18): the
  vhost-vsock device of `atomos_qemu::machine::Machine`, the QEMU test of
  two guests whose context IDs differ, and the listener's sandbox claim
  on a running unit.
- The listener is not carried by an image until the module of a KubeVirt
  node exists (roadmap M11.1); its units are its crate's
  (`data/atomos-instance-listener.{socket,service}`) until then.
- Holder (M5.114 part 4) and the build VMs' channel (M15.42) use vsock too:
  each takes a port of its own beside 640. *Amended 2026-12-30* (the
  owner's D-20261230-0055-4 and D-20261230-0015;
  [0056](0056-the-build-sandbox-a-central-facility.md) as amended
  2026-12-30): no build runs in a VM, so the build VMs' channel goes with
  roadmap M15.42, dropped; the holder's stays.
