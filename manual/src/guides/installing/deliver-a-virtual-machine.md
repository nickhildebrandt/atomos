---
type: how-to
area: installing
status: planned
---

# Deliver a virtual machine

Write a virtual machine's disk with `atomos installer write <file>.img <machine>`: the one sparse raw file every hypervisor starts, and beside it the descriptor `<file>.vmdk` by which VMware reads the same file (Q-427).
