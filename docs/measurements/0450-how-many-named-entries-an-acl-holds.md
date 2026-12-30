# 0450 -- how many named entries an ACL holds

**Date:** 2026-12-26 and 2026-12-27
**Question:** `ci/host-setup.sh --slots <count>` gives each slot one named
entry (`u:<slot>:x`) in the access ACL of every directory between the
person's home and the places a slot reads (`passable`; CONTRIBUTING §2).
How many such entries does one directory's ACL hold on the file systems the
gate hosts use, and so how many slots can the script make (roadmap M0.497)?
**Answer:** On ext4 with 4 KiB blocks, an access ACL alone, or beside a
default ACL small enough for the inode's own room (one named entry), takes
**503** named entries; the 504th is refused with `ENOSPC`. A default ACL
that does not fit in the inode shares the one extended-attribute block:
beside a default ACL of 8, 40 and 100 named entries, the access ACL takes
490, 458 and 398. On XFS (the build VMs' work disk) it takes 5,457, and
the 5,458th is refused with `E2BIG`. So `--slots` stops at **499**: the
most that leaves room for four entries of the person's own in an access
ACL alone on ext4. A directory on the way that carries a large default ACL
holds fewer, and there `setfacl` refuses the entry with `ENOSPC` and the
script stops at that directory.
**Amended 2026-12-30:** the bound is gone with its cause: a gate host's
accounts read the toolchain and the programs in root's places
(`/opt/atomos`, roadmap M0.678), and no directory of the person's is opened
to them; `--slots` takes up to 999, the names' three digits.

---

## Input and hardware

- **Hardware:** `atomos-build7`, one of the Azure Spot build VMs
  (`build-vms.md` of the coordination folder), kernel
  `6.12.122+deb13-cloud-amd64` (read in the run). Its system disk,
  `/dev/nvme0n1p1`, is ext4 with 4 KiB blocks, mounted
  `rw,relatime,discard,errors=remount-ro`; the home directories are on it,
  as a person's home is on a gate host. Its work disk, `/dev/md127`, is XFS
  with 4 KiB blocks (`attr2,inode64,noquota`).
- **Input:** an empty directory made with `mktemp -d` in the slot's own
  home (ext4) and in its block directory under `/srv/work` (XFS); the named
  entries are numeric user IDs from 200000 on, which no user holds (the ACL
  takes an ID whether a user has it or not); the default ACLs' entries are
  IDs from 190000 on.
- **What the answer depends on:** the file system, its block size and its
  inode size (the room for extended attributes inside the inode), and every
  other extended attribute of the directory. Another file system is read the
  same way before it holds a person's home on a gate host.

## Command lines

Each through `vm-run.sh <worktree> -- bash -c "<script>"` as the lane's slot
(`VM_HOST=atomos-build7`), the directories removed by name at the end:

```
count() {
    local d=$1 n=0 u
    for u in $(seq "$2" $(($2 + 5999))); do
        setfacl -m "u:$u:x" "$d" 2>"$d.err" || { echo "refused entry $((n + 1)): $(cat "$d.err")"; break; }
        n=$((n + 1))
    done
    rm -f -- "$d.err"
    echo "named entries held: $n"
}
uname -r
for base in "$HOME" "$PWD"; do
    findmnt -no SOURCE,FSTYPE,OPTIONS -T "$base"
    stat -f -c 'block size %S' "$base"
    d=$(mktemp -d "$base/acl.XXXXXX")
    echo "== $base: an access ACL alone"; count "$d" 200000
    rm -rf -- "$d"
    d=$(mktemp -d "$base/acl.XXXXXX")
    setfacl -d -m "u:199999:rx" "$d"
    echo "== $base: beside a default ACL of one named entry"; count "$d" 200000
    rm -rf -- "$d"
done
```

The second run, on ext4 alone, with the same `count` (up to 1,000 entries):

```
for k in 8 40 100; do
    d=$(mktemp -d "$HOME/acl.XXXXXX")
    for u in $(seq 190000 $((190000 + k - 1))); do setfacl -d -m "u:$u:rx" "$d"; done
    echo "== $HOME: beside a default ACL of $k named entries"; count "$d" 200000
    rm -rf -- "$d"
done
```

A first, single reading of the access ACL alone on ext4 (2026-12-26 21:4x,
the same VM) gave the same 503.

## Raw readings

```
6.12.122+deb13-cloud-amd64
/dev/nvme0n1p1 ext4 rw,relatime,discard,errors=remount-ro
block size 4096
== /home/lane14: an access ACL alone
refused entry 504: setfacl: /home/lane14/acl.N0GUaN: No space left on device
named entries held: 503
== /home/lane14: beside a default ACL of one named entry
refused entry 504: setfacl: /home/lane14/acl.JzxlOY: No space left on device
named entries held: 503
/dev/md127 xfs rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,sunit=1024,swidth=4096,noquota
block size 4096
== /srv/work/blocks/atomos-moreslots: an access ACL alone
refused entry 5458: setfacl: /srv/work/blocks/atomos-moreslots/acl.26q8Ys: Argument list too long
named entries held: 5457
== /srv/work/blocks/atomos-moreslots: beside a default ACL of one named entry
refused entry 5458: setfacl: /srv/work/blocks/atomos-moreslots/acl.yeygQ9: Argument list too long
named entries held: 5457
```

```
== /home/lane14: beside a default ACL of 8 named entries
refused entry 491: setfacl: /home/lane14/acl.a6Xlv1: No space left on device
named entries held: 490
== /home/lane14: beside a default ACL of 40 named entries
refused entry 459: setfacl: /home/lane14/acl.D1CeKr: No space left on device
named entries held: 458
== /home/lane14: beside a default ACL of 100 named entries
refused entry 399: setfacl: /home/lane14/acl.NXierq: No space left on device
named entries held: 398
```

## Reading

| Directory on | Beside it | Named entries held | Refused with |
| --- | --- | --- | --- |
| ext4, 4 KiB blocks | nothing | 503 | `ENOSPC` |
| ext4, 4 KiB blocks | a default ACL of 1 named entry | 503 | `ENOSPC` |
| ext4, 4 KiB blocks | a default ACL of 8 named entries | 490 | `ENOSPC` |
| ext4, 4 KiB blocks | a default ACL of 40 named entries | 458 | `ENOSPC` |
| ext4, 4 KiB blocks | a default ACL of 100 named entries | 398 | `ENOSPC` |
| XFS, 4 KiB blocks | nothing, or a default ACL of 1 | 5,457 | `E2BIG` |

ext4 keeps a directory's extended attributes in the room left in its inode
and in one further block. The access ACL is stored with 8 bytes for a named
entry and 4 for each of the owner's, the group's, the mask's and the
others'; one 4 KiB block, less its header and the attribute's entry, takes
503 named entries. A default ACL of one entry fits in the inode's room and
takes nothing from the block; one of 8 or more goes to the block too, and
each of its entries takes the room of about one entry of the access ACL
(8 entries: 13 fewer; 100 entries: 105 fewer).

## Conclusion

- `ci/host-setup.sh --slots` takes a count from 1 to 499: the 503 an
  access ACL alone holds on ext4 with 4 KiB blocks, less four for named
  entries of the person's own. It is the most a directory can take, not a
  promise for every directory: one with a default ACL of more than a few
  entries, or with other extended attributes in its block, holds fewer
  (above), and there `setfacl` is refused with `ENOSPC`, which stops the
  script at that directory (`set -e`) with the directory named.
- The build VMs' homes are on ext4 with 4 KiB blocks and their directories
  on the way carry no default ACL (2026-12-26: `/home/nick` holds the
  access entries of `lane01` to `lane128` and nothing else of the kind), so
  128 slots, made on `atomos-build7`, are far within it.
- On XFS the bound is past 5,000 and plays no part.
