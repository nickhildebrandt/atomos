# finding-not-acknowledged

**A held finding is not acknowledged.** · Category: configuration sense ·
Kind: [refused](README.md#four-kinds) -- an error, never acknowledged
itself: the finding it names is.

## What it says

A finding [held until acknowledged](README.md#four-kinds) is raised, and
no acknowledgement answers it: none names it -- its identifier, and its
subject where its entry has one -- or the one that names it has lapsed.
`validate` and `build` say it for every such finding at once, each with
the line that raised it, what the finding says, and the acknowledgement
to copy into the file whose line raised it:

```text
error[finding-not-acknowledged]: gw.atomos.yaml: warning[pool-without-integrity] holds the build until it is acknowledged
  --> gw.atomos.yaml, line 12, pools.mirrored
   = the pool "data" finds its checksum errors and does not repair them ...
   = severity: high -- what is at stake on the machine, against its project's scale
   = mend it -- docs/warnings/pool-without-integrity.md says how -- or acknowledge it in the machine's file, with why it is right anyway:
       acknowledge:
         - warning: pool-without-integrity
           subject: data
           digest: 3f9a...c1
           because: <why it is right anyway>
```

The `digest` it prints is SHA-256 of the finding named by its parts, in
atomos's one framing of such a name (CONTRIBUTING.md §13) -- its
identifier, its subject and its facts -- what its producer names it raised
for, the ports, the setting, the owner and the project's tier, never its
wording or the line it was written at -- in 64 lower-case hexadecimal
digits. A finding of the hardware is acknowledged for no facts, and prints
none. Its severity is the risk analysis's
([the catalogue](README.md#severity)).

Where an acknowledgement names the finding and answers it no more, the
error says why before the acknowledgement to copy:

```text
   = its acknowledgement answers it no more: the facts it was given for have changed: it names the digest 3f9a...c1, and theirs is now 7b20...e4
```

-- or `it names no digest of the facts it answers, which every
acknowledgement of a finding of the configuration does: theirs is ...`,
or `it expired on 2027-06-30`, a day after its `expires`. A finding
raised at a line of the project's file is acknowledged in the project's
file, and the error says so.

## Why it is refused

Every finding about the configuration's described desired state stops the
command until the configuration says, with a reason, that it is right
anyway ([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)):
a weakening nobody chose in writing is not built. An acknowledgement is
bound to what it was given for: its `digest`, required, answers those
facts alone, so that a reason written for one port, one setting or one
owner is not taken for another the day they change (evening item 3.4 (a));
one without a digest answers nothing. With `expires` it answers until that day, and the finding holds
again from the day after -- an exception granted for a while ends without
anybody having to remember it.

## What to do

Mend what the finding names -- its page says how -- or acknowledge it in
the file the error names, with why it is right anyway: copy the lines it
prints, the `digest` among them, and write the reason. For
a lapsed acknowledgement, read the finding again: where the reason still
holds, write the new digest or a later `expires`; where it does not, mend
the configuration.
