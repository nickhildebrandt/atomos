# Specification: storage

The requirements of the places data lives -- here, so far, what the
machine's disks are, as the hardware reader tells them to the plan of the
pools, atomos Setup's storage screen, `atomos install` and `atomos test`
(Q-507; roadmap M19.16) -- each once, with a stable identifier that is
never reused (decision 0259, proposed: the test strategy's specification,
a page per area). A test names the requirement it verifies in the first
line of its doc comment, as `Verifies: REQ-STORAGE-<n>`. A disk told wrong
plans a pool on it wrong -- shingles resilvered for days, a cache that
loses what it acknowledged, a RAID volume taken for a disk -- which the
plan says and a person can mend, so the area's integrity level here is
major (decision 0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-STORAGE-341 | The hardware reader shall tell each disk of the machine's own as one class from the kernel's files alone -- `nvme` where REQ-PLANE-16 counts it on `NVMe`, `virtual` where a paravirtual transport (virtio, Xen, Hyper-V's VMBus, VMware's PVSCSI) or an `NVMe` fabric is above it, otherwise `hdd` where its queue says it rotates and `ssd` where it does not, a disk of no size being none of the machine's. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition, boundary |
| REQ-STORAGE-342 | The hardware reader shall take each disk's logical and physical sectors and its write cache -- `write-back` or `write-through` -- from the block layer's queue, say any fact of a disk `unread` whose file cannot be read or says what the kernel never writes and the host's for a virtual disk's medium, and refuse the machine's reading, naming the file, only where a disk's size or identity cannot be read. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition, boundary, fault-injection |
| REQ-STORAGE-343 | The hardware reader shall say a disk's zone model as `host-managed` where the kernel zones it, as `host-aware` or `drive-managed` where the disk declares it, as `drive-managed-listed` where its model number is on a maker's published list, and as `not-reported` otherwise, never guessed from a family or a capacity -- a virtual disk's the host's, one whose file cannot be read `unread` (REQ-STORAGE-342). | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition, boundary |
| REQ-STORAGE-344 | The hardware reader shall say whether an ATA disk can bound its error recovery from its IDENTIFY's word 206 -- `supported` where the SCT command transport and its Error Recovery Control command are both set, `unsupported` otherwise -- and `not-reported` for a disk that shows no IDENTIFY -- a virtual disk's the host's, an IDENTIFY that cannot be read `unread`. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition, boundary |
| REQ-STORAGE-345 | The hardware reader shall name the mass storage controller each disk hangs off, and shall say `raid-volume` where its controller's driver presents it as a logical volume, `raid-mode` where a RAID bus controller is above it, and `no-raid` otherwise -- a virtual disk's the host's, a file it is told by that cannot be read `unread`. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition |
| REQ-STORAGE-346 | The hardware reader shall place each disk by the enclosure and the slot the enclosure services link it from, else by the port udev names it by, and shall list a disk the kernel reaches by several paths -- one identity and one world-wide name -- once, with its other paths. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition |
| REQ-STORAGE-347 | The hardware record shall write each disk as one line of its facts in one order and one spelling, and its reader shall read that line back as the disk it was and refuse any other form of it. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: syntax, property |
| REQ-STORAGE-348 | When the installer looks for the disks its settings name, it shall find each by the identity the hardware reader records it by -- its serial, an `NVMe` namespace's controller serial with its NGUID, EUI-64 or number, a USB disk's USB device's serial, else the kernel's name -- so that a plan's written name and the disk the installer writes are one. | Q-507; roadmap M19.16, amended 2026-12-26 | in force | functional.correctness | major | test: partition |
