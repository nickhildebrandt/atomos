# field-version-not-kept

**The version a machine runs in the field is not kept whole here.** ·
Category: the test · Kind: [operational](README.md#four-kinds) -- recorded
and shown, never acknowledged: it is about what a store of versions holds,
not about the configuration.

## What it says

`atomos test` of a project says, before it builds, what each machine runs in
the field: the version its last report named, read and kept by the
publication from this computer that read it settled, and the finished build
of that version its store keeps (`<keys>/published/`). This finding says
that the store does not keep that version as the machine ran it:

- the image kept under the version names another root hash than the one the
  machine said its system was verified against -- another image of the same
  inputs' moment, never taken for the version the machine runs;
- the store cannot be taken: its lock cannot be opened, or the directory
  is not its owner's to make so;
- the version kept does not hold together: its UKI is not the one its
  build's record names, its record does not read or is of another version,
  a file of its finished build is missing, its UKI names no root hash, or
  the report kept does not read.

The finding names which, and where. A machine that runs a version this
computer never pushed it -- installed by its stick and not yet published to,
or published to from another computer -- is no finding: its version becomes
known here with the first publication from here, and the test says so in a
note.

## Why it warns

A publication keeps every version it pushes whole and prunes only once the
machine settled on the newest
([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md)),
so that the version a machine runs, once a publication from here pushed it
one, is here to start -- the version before an update, which a rehearsal of
the update starts the machine at (roadmap M16.3). Where it is not, there is
no version before to start: nothing is built again in its place, as only the
same atomos builds a record's image again, and an image built again is only
the machine's where its root hash is.

## What to do

Take the version's directory under `published/` away, as the finding says,
and publish to the machine again: the publication keeps the version it
pushes whole, and the next report it reads settled names it.
