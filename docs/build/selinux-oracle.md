# The oracle of atomos's policy compiler: `secilc` in a throwaway guest

atomos holds its SELinux policy as a typed model and compiles it itself to
the kernel's binary policy and `file_contexts`; CIL is the model's printed
form, and no foreign compiler runs in a build or lies on an image
(D-20261229-2247; lsmchoice §13 point 3; the cilparse cut of 2026-12-30).
The SELinux project's own compiler, `secilc`, is what that compiler is held
to, as `mksquashfs` holds atomos's squashfs writer ([decision
0005](../decisions/0005-own-squashfs-writer.md), requirement 2): `secilc`
compiles the policy atomos prints, which must succeed where atomos's
compiler succeeds and fail where it refuses, and where both succeed the
binary policy and `file_contexts` are compared. Foreign CIL -- the
reference's examples, another distribution's -- is test data for `secilc`
alone, never read by atomos. `secilc` runs only here, in a guest made for
one run and thrown away with it, never in the build, never on a build
machine's own system and never on an image.

There is one definition of that guest,
`crates/atomos-testkit/data/selinux-oracle/guest.sh`, and every job that
asks the oracle uses it: the print of every test model that is a whole
policy (03-cilparse), the base compiled while atomos's compiler cannot yet
(04-selinuxbase1), the resolution's, the binary's and MLS's comparisons
(04-cilresolve, 05-cilbinary, 06-cilmls). What a test holds is the guest's
recorded answers, kept beside that test as fixtures, as the multipart
readers' answers are (`crates/atomos-http/tests/fixtures/multipart/`); no
test calls `secilc`.

## What the guest is

- **A Debian 13 root, made for the run and removed after it**, by
  `mmdebstrap --mode=unshare` on a build VM through `vm-run.sh`: nothing is
  installed on the VM, and nothing of the root is kept but the answers.
  `secilc` is a compiler and needs no kernel of its own, so the guest is a
  root, not a virtual machine; a policy is loaded by a kernel only in
  atomos's own test images (02-selinuxkernel), from atomos's own compiler.
- **The SELinux userspace release the line pins**: libsepol and secilc
  3.12.2, the release of the line's recipes `libsepol` and `libselinux`
  (`crates/atomos-base-line/data/recipes/libsepol.yaml`). Both archives are
  held to their SHA-256 and to the project's signature by the key the
  recipes carry (`crates/atomos-base-line/data/keys/selinux.asc`), before
  anything of them is built. A test holds the guest's release, address,
  key and digest to the recipes' (`crates/atomos-base-line/tests/recipes.rs`,
  `the_oracle_guest_builds_the_release_the_line_pins`): when the recipes
  move to another release, the guest moves with them.
- **Debian's archive as it is on the day of the run, not pinned** -- a
  departure from the oracles of `ci/oracles.tsv`, whose Debian packages
  `ci/oracles/packages.lock` pins (decision 0077). The root gives the guest
  only its C compiler, `make`, `flex` and `gpgv`; what answers is `secilc`
  of the pinned release, and `versions.tsv` records the root's packages
  beside every answer, so that an answer that moves with the root is seen.
- **Built as its project builds it**: libsepol with its CIL compiler, by
  its own Makefiles and Debian's compiler, then `secilc` against it,
  linked with this release's static library alone, so that the root's own
  `libsepol.so.2` -- Debian's, an older release -- is never what compiles.
  The line's recipe leaves CIL out of libsepol (`DISABLE_CIL`); here, and
  only here, it is built.

## How a job hands it a policy, and what it reads back

A job hands the guest a directory of cases: each case a directory of its
own, named `[a-z0-9-]+`, holding the CIL compiled together -- for a policy
atomos printed, the one file `policy.cil`; for a case of several files,
each `*.cil`, in the order of their names -- and, where the case asks it,
`secilc.args`, the arguments to `secilc` beside the files, one a line
(`-c` and the policy version, `-M` and `true` for MLS,
`--disable-neverallow`, ...). Its answers go to a directory of their own:

- `readings.tsv`: a row a case, in the order of their names -- the case,
  `secilc`'s exit status (0: accepted; any other: refused), the SHA-256 of
  the binary policy and of `file_contexts` it wrote (`-` where it wrote
  none), and the SHA-256 of the CIL it was handed, the case's files in the
  order of their names as one text, so that a test holding an answer holds
  it to the text it answers (a base's print, 04-selinuxbase1);
- `<case>/policy`, `<case>/file_contexts`: what it wrote;
- `<case>/messages`: what it said, its standard output and error;
- `versions.tsv`: the release, its two archives' SHA-256, the compiler and
  the root's packages.

## The compiler's cases

atomos's compiler (`atomos-selinux-compiler`) resolves a policy's names,
expands its attributes and rules to types and proves its neverallows
(roadmap M4.329); it is held to `secilc` case by case, each a model its
tests build: `crates/atomos-selinux-compiler/tests/golden/oracle/<case>/policy.cil`
is the case's print (`Policy::whole_text`), its golden and the case handed
to the guest, and `crates/atomos-selinux-compiler/tests/fixtures/oracle/`
holds the guest's answers. Each case's test holds both verdicts alike --
`secilc` compiled it and atomos makes its `Expanded`, or both refuse, and
`secilc` said what the test names -- and the text the answer is to by its
SHA-256: one test a refusal of `secilc` the model can reach (CONTRIBUTING
§5d rule 17), and every neverallow breaker. Rule 17 is met by the model's
reader (`Policy::read`) and the compiler together: the reader judges each
statement alone, as a program's part is read without the base, and what
`secilc` refuses across statements the compiler refuses; a caller trusts a
policy only through an `Expanded`, never through a text read alone. A case changed is blessed
(`ATOMOS_BLESS=1`) and the guest asked again over the golden directory:

    ~/tcc/atomos-coordination/vm-run.sh <worktree> -- \
        bash crates/atomos-testkit/data/selinux-oracle/guest.sh \
        crates/atomos-selinux-compiler/tests/golden/oracle <answers>

its `readings.tsv`, `versions.tsv` and each case's `messages` kept as the
fixtures.

## Running it

On a build VM, from the synced block (`vm-run.sh` runs a command there;
the cases are a directory of the tree or one the command makes there):

    ~/tcc/atomos-coordination/vm-run.sh <worktree> -- \
        bash crates/atomos-testkit/data/selinux-oracle/guest.sh <cases> <answers>

and the answers brought home (`tar`, `gzip` and `base64` between two
marker lines, as every result of a VM run is). The guest needs the VM's
network for the release and Debian's archive, and a few minutes. Its first
runs (atomos-build14, 2026-12-30), five cases of `secilc`'s own tests, gave
byte-identical answers twice ([the recipes](recipes.md#selinuxs-userspace)
say what they answered).
