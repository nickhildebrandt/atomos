# 0369 -- where a kernel profile can be sampled

**Date:** 2026-12-25
**Question:** The kernel's AutoFDO and Propeller builds (roadmap M24.80)
optimise it by a profile of where its branches go under atomos's own
workloads. Such a profile is made only from the processor's branch records,
sampled by `perf record -b` on a machine that runs the kernel to be
optimised (the kernel's `Documentation/dev-tools/autofdo.rst@v7.3`,
"Workflow", step 3: Intel's last branch record; on AMD, branch sampling
(`brs`) on Zen3 or `amd_lbr_v2` on Zen4). Can the build VMs, where the
measurements of atomos's builds and QEMU tests run, sample it -- the VM
itself, or a QEMU guest on it?
**Answer:** **No.** The build VMs give their guest no hardware
performance-monitoring unit at all: the kernel registers no `cpu` event
source, and the processor flags name none of the counters or branch
facilities. KVM's `enable_pmu` reads `N` on them, so a QEMU guest there is
given no virtual PMU either. Without counters there is no `perf record -b`. The profile is
therefore sampled on a machine of its own that boots the kernel and has
branch records; which machine is the owner's question (M24.80).

The runs' captures (the lane's log folder `kernelprofile-evidence-0369/`)
are not in the repository: they name the build machines' account and its
home. The readings below are quoted from them, and the commands read them
again on any build VM.

---

## Input and hardware

- **Hardware:** six of the Azure build VMs, as the build machines' runner
  chose them (any VM): `atomos-build3`, `-build8`, `-build13`, `-build14`,
  `-build19` and `-build21`, each a 64-vCPU Azure Spot VM with an
  AMD EPYC 9V45 (read on build8, build14 and build19), running Debian 13's
  cloud kernel `6.12.122+deb13-cloud-amd64` (read on build8, build13 and
  build14); their sizes and memory are in `build-vms.md` of the
  coordination folder. Memory and storage do not bear on the question:
  what is read is whether the processor's counters reach the guest.
- **Input:** none; what was read is the guest's own view of its processor
  and of KVM.
- **What the answer depends on:** the hypervisor's choice to expose a
  virtual PMU. A different VM size or provider may expose one; such a
  machine is read the same way before it is used. The answer is read on
  these six VMs, all of one image and VM family; the other build VMs are
  set up alike (`build-vms.md`) and were not read.

## Command lines

Each on the build VM named beside it, from a checkout of the block's tree:
the commands read and write nothing, and no package was installed (the
build VMs stay as host-setup leaves them); the runner itself synced the
tree to the VM as it does for every run:

```
grep -m1 -E '^(flags|model name)' /proc/cpuinfo           # build19: the first match only, the model
grep -m1 ^flags /proc/cpuinfo                             # build8
ls -l /sys/bus/event_source/devices                       # build3
uname -r                                                  # build13
grep -H -m2 -E '^(model name|flags)|^[YN01]$|^[0-9]+\.' \
    /proc/cpuinfo /sys/module/kvm/parameters/enable_pmu \
    /proc/sys/kernel/osrelease                            # build14, then build8
ls /sys/bus/event_source/devices                          # build19, then build21
```

The captures, with the runner's own lines naming the VM each ran on, are
kept outside the repository (see the note after the answer).

## Raw readings

The model (build19, build14, build8):

```
model name	: AMD EPYC 9V45 96-Core Processor
```

The whole flags line, read the same on build8 (twice) and build14:

```
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology tsc_reliable nonstop_tsc cpuid extd_apicid aperfmperf tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy svm cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw topoext vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves user_shstk avx_vnni avx512_bf16 clzero xsaveerptr rdpru arat npt nrip_save tsc_scale vmcb_clean flushbyasid decodeassists pausefilter pfthreshold v_vmsave_vmload avx512vbmi umip avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid fsrm avx512_vp2intersect
```

KVM's PMU support (build14 and build8):

```
/sys/module/kvm/parameters/enable_pmu:N
```

The event sources, the same on build3, build19 and build21:

```
breakpoint
kprobe
msr
software
tracepoint
uprobe
```

## Reading

| Needed for a branch profile | The kernel's sign of it | Read on | Found |
| --- | --- | --- | --- |
| Hardware counters at all | a `cpu` event source (on a hybrid Intel processor `cpu_core` and `cpu_atom`) | build3, build19, build21 | none |
| AMD Zen4: the branch stack | the flag `amd_lbr_v2` | build8, build14 | absent |
| AMD Zen3: branch sampling | the flag `brs` | build8, build14 | absent |
| Intel: the last branch record | the flag `arch_lbr`, or the counters' `caps/branches` | -- | not an Intel machine |
| A virtual PMU for a QEMU guest | KVM's `enable_pmu` | build8, build14 | `N` |

Further counter flags a processor with counters shows (`perfctr_core`,
`perfmon_v2`) are absent too (build8, build14). The flags the VM does
pass (`svm`, `npt`) let it run KVM guests, which is how the QEMU tier
runs; with `enable_pmu` at `N`, KVM gives none of them a PMU.

## Conclusion

- The profile of M24.80 cannot be sampled on the build VMs, nor in QEMU on
  them. Building the kernel, converting a profile and building the
  optimised kernel can run there; only the sampling needs another machine.
- That machine boots atomos's kernel built with `CONFIG_AUTOFDO_CLANG=y`
  and runs every image kind's workloads under `perf record -b`; its
  processor needs Intel's last branch record or AMD's `amd_lbr_v2` (Zen4)
  or `brs` (Zen3) (autofdo.rst, step 3). Whether a profile sampled on one
  vendor's processor serves the other is measured on both where two
  machines are at hand: autofdo.rst says only that "using the profile
  generated on Intel architecture to build a kernel for AMD architecture
  can also yield performance improvements", where the
  performance-critical code is architecture-independent.
- Before a machine is used for it, its flags, its event sources (with
  the counters' `caps/branches` on Intel) and, for a VM, its hypervisor's
  PMU are read as above, and the reading is added here.
