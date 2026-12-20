---
type: how-to
area: installing
status: planned
---

# Write a boot medium

Build the project's machines and write its installer medium onto a USB stick or a disk with `atomos installer write`: every machine whose target is an installation, each chosen from the stick's boot menu, laid out in the sectors of the disk it goes onto -- 512 bytes, or 4096 for a disk of native 4096-byte sectors. Name the stick by its device, `/dev/sdb`, and confirm by typing its name; a file is laid out for a disk of exactly its size. Until atomos Setup is built, the medium starts the chosen machine and installs nothing.
