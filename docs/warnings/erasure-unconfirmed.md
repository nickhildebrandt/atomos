# erasure-unconfirmed

**A disk the settings name holds data its erasure was not confirmed for.**
· Category: the hardware · Kind: [refused](README.md#four-kinds) -- an
error, never acknowledged.

## What it says

atomos Setup, started from the project's medium by the entry of one
machine, reads each disk that machine's settings name before it writes or
zeroes anything (roadmap M8.50, [atomos Setup](../modules/setup.md)): by
its partition table, its ESP's machine record and the versions there --
each read from the signed `.osrel` of a UKI the running image's signers
admit, never from a file's name (roadmap M8.51) -- and each pool member's
labels as ZFS writes them, and, on a disk without a table, the signature
of any format atomos knows where the format keeps it. A disk is blank only
where nothing is found -- no table, no signature, its first and last
mebibyte noughts -- and is installed as it always was, and nobody is
asked. A disk holds the chosen machine's own installation only where all
of it is there: the table's GUID atomos draws from the machine and the
disk's serial, an atomos machine ID on its ESP, settings there that name
this machine where they name one, at least one UKI there signed by the
project's db key, whose certificate the running image carries in
`/usr/lib/atomos/secure-boot-db.pem`, and a pool member whose ZFS labels
name a pool, none made yet, or a creation cut short; lacking any of them, it is asked for as anything else a disk
holds is. `atomos install` asks the same questions through the same code
(`atomos_installer::erasure`). A disk that holds anything -- the chosen
machine's own installation, another machine's, another system's
partitions -- Setup names with its maker, model, size and serial and what
it holds, and asks for a word typed out at the console to erase it: the
name of the machine found on the disk -- the chosen machine's own name on
its own installation, the other machine's name on another's -- or the
disk's serial where the disk names no machine. Where the disk holds the
chosen machine's own installation Setup says first that the update that
keeps the data is the way to bring the machine a version, which Setup does
not make yet. Any other answer, Enter alone, or no console to ask on, and
Setup ends 1 with nothing written:

```text
note: atomos Setup found box installed: /dev/sda (sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1), the disk TEST-DISK-1 of the pool data, which holds the atomos installation of box (version 20261229t1000z; the pool data, 23.5 GiB)
note: The update that keeps box's data and brings it version 20261230t0800z comes first, and atomos Setup does not make it yet, so nothing has been written: to keep box's data, take this medium out and start box from its disks; `atomos publish` brings it this version where box runs a receiver of versions
note: Installing box anew instead erases everything on these disks:
note: /dev/sda (sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1), the disk TEST-DISK-1 of the pool data, which holds the atomos installation of box (version 20261229t1000z; the pool data, 23.5 GiB)
Installing box anew erases everything on /dev/sda; anything but its name, or Enter alone, writes nothing. atomos Setup waits 30 minutes for it, until 03:45 UTC by this machine's clock; unanswered, nothing is written. Type box to go on:
error: nothing has been written: installing box anew erases everything on /dev/sda, which only box typed out confirms, and it was not typed (`erasure-unconfirmed`)
       Nothing more happens here: hold the power button until the machine turns off.
```

Where nobody can be asked -- standard input no terminal -- the error ends
`and there is no terminal or console to ask on` instead, and where nobody
answered in time, `and nobody answered within 30 minutes`. Setup's unit reads the
kernel's console (`StandardInput=tty`, `TTYPath=/dev/console`). Whatever
was typed there before the question appeared is thrown away before it is
asked, and the question, on the console and in the journal at once, says
what Setup waits for and until when -- a time of day in UTC by the
machine's clock, and 30 minutes. Unanswered for 30 minutes, the question
ends and Setup says so, nothing written; an unattended Setup that finds
something on a disk says at once what it waits for and until when. The
wait takes nothing from the write, which has its two hours whenever the
answer comes. A disk of another machine's installation is
named the same way, without the update's line, and asked for that
machine's name (`anything but other's name, the machine it holds`); a disk
of another system, or one without a table that holds a format's
signature or anything at its front or its end (`which holds no partition
table but a LUKS volume`), for its serial (`anything but its serial,
TEST-DISK-1`).
Disks asked for different words are asked one after the other, and every
one must be answered before anything is written.

Setup reaches no catalogue, so the finding is said by its identifier at
the end of the error, as the installer says a hardware shortfall.

## Why it is refused

The choice of a machine in the medium's menu chooses what Setup installs,
and the person at the machine may not be the administrator who wrote the
medium: a medium left in a machine that is running, a wrong entry chosen,
a serial written wrong, a disk moved between machines all meet a disk that
holds data. A disk's data is what an installation cannot give back, so
erasing it is a choice of its own, confirmed by a word typed out in full,
the same question `atomos install` asks through the same code. The name is
the one found on the disk,
not the one being installed, so that a person who installs `box` every
day does not erase `other` by the habit of typing `box`
([`atomos install`](../../manual/src/concepts/how-a-machine-is-installed.md#confirmed-by-its-name)).
Enter alone never erases. An installed machine is brought a version by the
update that keeps its data, never by installing it anew.

## What to do

To keep the data: take the medium out and start the machine from its
disks. `atomos publish` brings it the version where the machine runs a
receiver of versions -- one whose vault opens at boot
([updates](../../manual/src/concepts/updates-and-boot-assessment.md)); a
machine atomos Setup installs today runs none, and takes a version with its
data kept only once Setup makes the update that keeps it. To install anew and erase the disks: start Setup again and type
the word each question names in full, at the machine's own console,
before the time the question says.
