---
type: explanation
---

# Virtual machines

A virtual machine is a whole computer made of software: a processor,
memory, disks, network cards and firmware that a program presents to an
operating system, which runs on it as on real hardware, with a kernel of
its own. Many virtual machines share one physical machine, each sealed off
from the others by the processor itself. This page explains how a modern
PC runs virtual machines with hardware support, how Linux's KVM and QEMU
divide the work, why virtio devices are fast, how a virtual machine gets
its own firmware and its own TPM, how it is moved between machines, and
how its isolation compares with a container's.

This page builds on [The kernel, processes and files](../linux/kernel-processes-and-files.md),
[How a PC starts](../boot/how-a-pc-starts.md) and
[Containers and Kubernetes](containers-and-kubernetes.md).

## The requirements

In 1974 Gerald Popek and Robert Goldberg stated what a processor must
offer so that a *virtual machine monitor*, or hypervisor, can run an
unmodified operating system efficiently: every instruction that could
reveal or change the state of the real machine must trap to the
hypervisor when a guest runs it, and every other instruction must run
directly on the processor. The x86 processor did not meet the requirement
for decades, and early hypervisors had to rewrite the guest's code as it
ran.

Intel's VT-x (2005) and AMD's AMD-V (2006) added a mode for guests to the
processor. A guest runs at full speed in that mode until it does something
that only the hypervisor may do -- use an I/O port, change a page table
root, halt -- and the processor then leaves the guest and hands control to
the hypervisor, an event called a *VM exit*. Later generations added
second-level address translation (Intel's EPT, AMD's NPT), so that the
processor translates a guest's memory addresses to the host's in
hardware, and an IOMMU (Intel's VT-d, AMD-Vi), which confines a device's
direct memory access to the memory of the guest it is given to.

## KVM and QEMU

On Linux, the work is divided between the kernel and a program.

- **KVM**, the kernel's support for virtual machines, has been part of
  Linux since 2007. It turns the kernel into a hypervisor: a program opens `/dev/kvm`,
  creates a virtual machine, gives it memory and creates its virtual
  processors, each of which is a thread of the program. KVM enters guest
  mode, takes the VM exits, and handles the ones that need the kernel.
- **QEMU** is the program. It sets up the machine -- a chipset such as
  the Q35, its memory map, its firmware -- and emulates every device the
  guest sees: disks, network cards, the graphics, the serial port, the
  TPM. When the guest uses a device, the VM exit reaches QEMU, which
  does what the real device would have done.

To the host, a virtual machine is therefore one QEMU process with some
threads. It is scheduled, limited by control groups and confined by the
same means as any process, which is how a host protects itself from a
compromised QEMU.

{{#diagram virtual-machines}}

### Devices made for virtual machines

Emulating a real network card or disk controller register by register is
slow: every register access is a VM exit. **virtio** is a family of
devices designed for virtual machines instead. The guest and the host share
rings of buffers in memory, *virtqueues*; the guest puts requests in, the
host takes them out and puts answers back, and a notification crosses the
boundary only once for many requests. virtio-blk and virtio-scsi for
disks, virtio-net for network cards and virtio-rng for randomness are
standard, specified by OASIS, and every current Linux kernel has their
drivers. With *vhost*, the host's side of a virtqueue runs in the kernel
instead of in QEMU, which saves more round trips.

### Firmware

A virtual PC starts like a real one, from firmware. **OVMF** is the UEFI
firmware for virtual machines, built from the EDK II project that most PC
firmware is made from. It keeps its UEFI variables -- the boot order, and
the Secure Boot keys -- in a *variable store*, a file of its own beside the
virtual machine. Whoever writes that file decides which keys the virtual
machine's Secure Boot trusts.

### A virtual TPM

A guest that seals secrets or proves what it booted needs a TPM. A
**virtual TPM** is a TPM 2.0 implemented in software, outside the guest:
on Linux, *swtpm*, which keeps the TPM's state -- its seeds, its NV
indices, its counters -- in a file on the host, and which QEMU connects to
the guest as a TPM device. The guest measures its boot into the virtual
TPM's PCRs exactly as on hardware, and seals to them in the same way.

## Moving a virtual machine

A running virtual machine can be moved to another host without stopping
it: **live migration**. QEMU copies the guest's memory to the target while
the guest keeps running, then copies again the pages the guest changed in
the meantime, and repeats until the remaining set is small. It then stops
the guest, copies the last pages and the devices' state, and starts the
guest on the target. The pause is typically tens to hundreds of
milliseconds. A guest that writes memory faster than the link can carry
it never converges, so migrations limit their bandwidth and their time.

Live migration moves memory, not disks: both hosts must reach the guest's
disks, through shared storage or a copy made beforehand. It helps with
planned work on a host. It does not help when a host fails, because the
memory is lost with it; then the guest has to be started anew elsewhere,
from its disk, as after a power cut.

## Virtual machines and containers

| | Container | Virtual machine |
| --- | --- | --- |
| Kernel | the host's, shared | its own |
| Isolation | namespaces, control groups, filters | the processor's guest mode and the IOMMU |
| Start | milliseconds | seconds, through firmware and a boot |
| Overhead | almost none | memory for its kernel, a little for each VM exit |
| Runs | Linux programs for the host's kernel | any operating system for the processor |
| A kernel flaw | reaches every container | stays in the guest |

The boundary of a virtual machine is the narrower interface: the
processor's guest mode and a set of emulated devices, rather than the
whole system call interface of a kernel. That is why code of different
trust levels, or a whole operating system of its own, belongs in a virtual
machine.

## Caveats

- **The host sees everything.** A virtual machine is only as trustworthy
  as its host. Whoever controls the host can read the guest's memory,
  disks and virtual TPM. A virtual TPM protects against a guest's own
  attackers, not against its host.
- **The hardware is shared.** Guests on one host share caches and
  processor resources, and side channels such as Spectre and L1TF have
  shown that a guest can sometimes read another's data through them.
  Kernels and hypervisors mitigate them, at a measurable cost.
- **Emulated devices are attack surface.** A flaw in a device QEMU
  emulates is a way from the guest into the host's QEMU process. Fewer
  devices, virtio rather than old hardware, and a confined QEMU make that
  surface smaller.
- **Time stops when the guest is paused.** A host that pauses or
  snapshots a guest stops its clock with it, and the guest may not notice
  that time passed. Leases and timeouts that assume a running clock can
  then be wrong, as [Quorum, consensus and split brain](quorum-and-consensus.md)
  explains.
- **Overcommitment hides costs.** A host can promise its guests more
  memory and processors than it has. It works until all of them need what
  they were promised at once.
- **A virtual TPM's state is a file.** It has to be kept, backed up and
  protected like the secrets it holds, and lost with it are the keys
  sealed in it.

## Where atomos uses it

- `atomos test` starts every image in QEMU with KVM, OVMF firmware and a
  virtual TPM from swtpm, as [Test an image](../../guides/testing/test-an-image.md)
  is to describe; the firmware's variable store is written by atomos
  itself, with the project's Secure Boot keys enrolled.
- A virtual machine is the same machine type as a PC, with UEFI, Secure
  Boot under the project's keys and a TPM, here a virtual one. Its vault opens
  by its virtual TPM like any machine's. Its disk is written by the
  installer as one raw image every hypervisor imports, as
  [Deliver a virtual machine](../../guides/installing/deliver-a-virtual-machine.md)
  is to describe.
- On a cluster, virtual machines run through KubeVirt and are treated like
  pods: interchangeable sets are replaced rather than updated in place,
  and every live migration carries a bandwidth limit, as
  [High availability in the app](../../concepts/high-availability-in-the-app.md)
  explains. This part is planned.
- A virtual machine's disk on a cluster is a ZFS volume that atomos
  replicates when the app inside does not, as
  [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  explains.

## Specifications

- [The KVM API](https://docs.kernel.org/virt/kvm/api.html), the Linux
  kernel's documentation of `/dev/kvm`
- [QEMU documentation](https://www.qemu.org/docs/master/), the machine and
  device emulator
- [Virtual I/O Device (VIRTIO) Version 1.4](https://docs.oasis-open.org/virtio/virtio/v1.4/virtio-v1.4.html),
  the OASIS standard for virtio devices
- [TPM 2.0 Library](https://trustedcomputinggroup.org/resource/tpm-library-specification/),
  the Trusted Computing Group's specification a virtual TPM implements
- [Popek and Goldberg, 1974](https://doi.org/10.1145/361011.361073),
  *Formal requirements for virtualizable third generation architectures*,
  Communications of the ACM 17 (7)
- [KubeVirt user guide](https://kubevirt.io/user-guide/), virtual machines
  as Kubernetes objects

## Related

- [Containers and Kubernetes](containers-and-kubernetes.md), isolation
  that shares the kernel
- [TPM 2.0 and measured boot](../boot/tpm.md), what a virtual TPM imitates
- [UEFI Secure Boot](../boot/uefi-secure-boot.md), the keys a variable
  store holds
- [Availability and failure domains](availability-and-failure-domains.md),
  why many guests on one host share its failures
