---
type: how-to
area: installing
status: planned
---

# Write a boot medium

Build the project's machines and write its installer medium onto a USB stick or a disk with `atomos installer write`: every machine whose target is an installation, each with its settings (`--settings <machine>=<file>`), chosen from the stick's boot menu, laid out in the sectors of the disk it goes onto -- 512 bytes, or 4096 for a disk of native 4096-byte sectors. Name the stick by its device, `/dev/sdb`, and confirm by typing its name; a file is laid out for a disk of exactly its size. The stick's menu waits for a machine to be chosen and starts nothing by itself: left in a machine, it writes no disk. The machine chosen starts atomos Setup, which installs it onto the disks its settings name, by their serials, and starts it from them -- choose the machine whose disks these are. A machine that takes updates finds its version on the stick too, signed with your administrator key as `atomos publish` signs one: the passphrase asked once for the whole stick, an approval first where the project's velocity brake wants one (`atomos approve --machine <machine>`), never a version older than one the machine was given, and good until the day `atomos installer write` says, 14 days ahead at least -- past it, write the stick again. Without your key the stick installs its machines and brings no update to one that runs, and says so.
