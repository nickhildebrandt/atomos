---
type: how-to
area: projects
listing: projects/office-machines
---

# Acknowledge a warning

Answer a warning that holds the build: mend what it names, or accept it in
the configuration with the reason it is right anyway, and say until when.
This page answers the warning a pool with no backup raises, on the
intranet server of [Create a project and add
machines](create-a-project.md).

## Before you begin

- A project that `atomos validate` refuses for a warning, with the error
  `finding-not-acknowledged`. A refusal that is no warning -- a field
  written wrong, a choice not written -- is mended, never acknowledged.
- What a warning is, and why it holds the build until it is mended or
  acknowledged, is explained in [How atomos
  speaks](../../concepts/how-atomos-speaks.md#a-warning) and [How a
  configuration is
  checked](../../concepts/how-a-configuration-is-checked.md#findings).

## Read the warning

The intranet server keeps its pages on a pool of two disks, and nothing
backs the pool up. `atomos validate` stops at it:

<!-- listing: refused/office-unacknowledged -->
```console
$ atomos validate intranet
? failed
Validate ./intranet.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[finding-not-acknowledged]: ./intranet.atomos.yaml: warning[data-without-backup] holds the build until it is acknowledged
 --> ./intranet.atomos.yaml, line 11, pools
...
  = mend it, or acknowledge it in the machine's file, by the block below
  = one block acknowledges the finding above: write it into the machine's file, each `because:` a sentence of why it is right anyway
  = an item may say until when it answers, `expires: YYYY-MM-DD`: from the day after, its finding holds again
      acknowledge:
        - warning: data-without-backup
          digest: 7701a109d2b17fe8f3d867184b9e62dd971e22ec0a9e5b20b9a9cf5f0a55309e
          because: <why it is right anyway>
error: refused: 1 refusal above
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for finding-not-acknowledged, data-without-backup
```

The warning says what it found, where -- the file and the line its finding
is raised at -- and the two ways on: mend it, as the page the last
note names explains, or acknowledge it, by the block below it. Mend it where
you can. Here the pages are kept in the office's repository too, and the
pool mirrors its two disks, so the office accepts the warning.

## Acknowledge it

Copy the block the refusal shows below its last warning into the file it
names, the machine's file here, and write your reason in place of `<why it
is right anyway>`. One block answers every warning of a file, one item
each; into a file that has an `acknowledge:` list already, the refusal
says the lines to add its items to. A list written in brackets is written
anew: the refusal says its lines, and the block holds its items again
among the new. A placeholder left in is refused at its line.

```yaml
{{#include ../../../listings/projects/office-machines/intranet.atomos.yaml}}
```

Each field of the entry has one task:

- `warning` names the finding by its identifier.
- `subject` names which one it is, where the finding is raised once for
  each of several things on the machine -- each service, network or
  account. The warning's lines show it where it is needed; this one has
  none.
- `digest` is the SHA-256 of the facts the warning was raised for: here,
  the pool. Copy it as the warning shows it. When the facts change -- the
  pool is renamed, another port is opened -- the digest no longer matches,
  and the warning holds the build again, so that you decide again.
- `because` is your reason, a sentence on one line. It is required: an
  acknowledgement without a reason is refused.

A warning raised at a line of the project file is acknowledged in the
project file, once for every machine. An acknowledgement that answers no
warning is refused.

## Let it end

An acknowledgement that is right for a while only says its last day, as
`expires:` with a date. From the next day on, the warning holds the build
again, and the refusal proposes the item anew, with your reason as you
wrote it and `expires: <last day as YYYY-MM-DD>` for the next last day, to
put in place of the one that expired. Here the acknowledgement's last day,
`expires: 2026-01-31`, is past:

<!-- listing: refused/office-acknowledgement-expired -->
```console
$ atomos validate intranet
? failed
...
error[finding-not-acknowledged]: ./intranet.atomos.yaml: warning[data-without-backup] holds the build until it is acknowledged
...
```

## Verify

Check the machine again:

```console
$ atomos validate intranet
Validate ./intranet.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables [..] s
 ✓ [2/6] Check schema and coherence [..] s
...
```

The warning holds the build no longer: the machine's configuration is
valid.

## Related

- [Warnings](../../reference/warnings.md), every warning by its
  identifier.
- [How a configuration is
  checked](../../concepts/how-a-configuration-is-checked.md#findings)
- [Create a project and add machines](create-a-project.md)
- `atomos validate`
