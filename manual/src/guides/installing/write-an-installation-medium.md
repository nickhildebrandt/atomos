---
type: how-to
area: installing
status: planned
---

# Write an installation medium

Build the project's machines and write its installation medium onto a USB stick or a disk with `atomos installer write`: every machine whose target is an installation, each with its settings (`--settings <machine>=<file>`), chosen from the stick's boot menu, laid out in the sectors of the disk it goes onto -- 512 bytes, or 4096 for a disk of native 4096-byte sectors. Name the stick by its disk, `/dev/sdb`, and confirm the erasing by typing its name; a file is laid out for a disk of exactly its size. The stick's menu waits for a machine to be chosen and starts nothing by itself: left in a machine, it writes no disk. The machine chosen starts atomos Setup, which installs it onto the disks its settings name, by their serials, and starts it from them -- choose the machine whose disks these are.
