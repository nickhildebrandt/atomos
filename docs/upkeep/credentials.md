# Credentials: keys, certificates and trust anchors

The runbook of the kind *credential* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
point 7, [the maintainers' part](README.md)): every key, certificate and
trust anchor with a lifetime -- the release key and its successor, the
Secure Boot keys and the Microsoft certificates option ROMs need, a
site's root and intermediates, SSH host certificates, administrators'
keys, machines' and ACME certificates, the upstream OpenPGP keys recipes
pin, Rust's release key, and the release index's expiry. A successor is
introduced before its predecessor is retired; a one-way act is taken only
with its recovery proven; every lifetime is tested at its boundaries with
the clock moved.

## Trigger

- **A date**: a credential's renew-before day or its end -- an
  administrator's key within its last month, a site's root from sixty days
  before its end (Q-162), an SSH host certificate from sixty days before,
  the release index before its expiry.
- **An advisory**: a key known to be compromised, or an algorithm
  weakened.
- **A loss or a theft** of the release key, or a suspicion of either.
- **A ceremony due**: the release keys made again before 1.0 (roadmap
  M2.13), the test release key on the test laptop retired in writing on
  2027-01-02 (D-20261222-2202, D-20261229-0241; the coordinator's ruling
  4 of 2026-12-29 16:17).

## Roles

- **The owner** holds the release key, a file whose security he looks
  after (D-20261223-0652-2), on a medium of his, and signs each version
  himself with it, by his command at his own computer
  (D-20261229-1147-8; [releases](../releases.md#signing-a-release)); he
  keeps its successor offline in a safe apart from it
  (D-20261227-1936-5), and holds the ceremony.
- **The release lane** writes the request into its outbox and checks
  the answer the owner copies back ([the release lane](../ci.md#a-release-built-once-and-signed-as-tested)).
  No signer runs on the test laptop.
- **A project's administrators** rotate the project's own keys with
  `atomos key`.
- **A machine** renews what renews itself: its TLS certificates, the
  intermediates issued anew at every boot, ACME certificates by their
  renewal information.
- **The coordinator** turns a date item into a brief, and does the test
  key's retirement as its own act.
- **The watch** says a renewal due and a renewal that did not happen (the
  blocks watchall and lifetimes).

## Before

1. Find the credential's lifetime where it is set, beside the code that
   issues it (until the block lifetimes generates one page of them):

   | Credential | Its lifetime | Renewed |
   | --- | --- | --- |
   | a site's root and intermediates | `atomos_vault::authority`'s `ROOT_DAYS` and `INTERMEDIATE_DAYS` (Q-162: ten years, a year at most) | root by a command; intermediates at every boot |
   | an SSH host certificate | `atomos_vault::ssh::certificate`'s `CERTIFICATE_DAYS` and `RENEWED_DAYS` (decision 0268) | by a build that opens the vault |
   | an administrator's key | `atomos_vault::administrator`'s `YEARS` and `GRACE` (Q-389) | by a command |
   | a workload's generated secret | none; `atomos validate` advises a rotation past the build's `generations::BOUND`, 90 days (roadmap M5.37) | when an operator asks, by a command; then by the builds that follow, a phase each |
   | a machine's TLS certificate | `atomos-cryptography`'s server `VALID_DAYS` | itself |
   | an update's manifest | `atomos_update::manifest::VALID_DAYS` | by publishing again |
   | the release index and its timestamp | `atomos_release_index::sign`'s `INDEX_LIFETIME` and `TIMESTAMP_LIFETIME` | 30 days (D-20261227-2253-10, PF5 as accepted): the owner signs it again, by his command, before they end, with or without a release; its renewal, the reminder and the day are the block 04-releasegate's (its item 4); the timestamp goes (D-20261227-1526-9) |
   | the release key and its successor | none: replaced by its successor, never by a date | a ceremony |
   | the project's Secure Boot db key | none: firmware does not check a certificate's dates (`atomos_engine::secure_boot`'s `NEVER`; the key Q-405) | by a KEK-signed db update |
   | an upstream's OpenPGP key | as the upstream set it, in `crates/atomos-base-line/data/keys/` | a new key file |
   | Rust's release key | as Rust set it, anchored in `crates/atomos-engine/src/programs/toolchain.rs` | a new anchor |

2. Read who trusts it and how they learn of a new one: a project's
   machines from its next build, a person's OpenSSH from `atomos ssh
   trust`, a host's `atomos` from the release index it fetches.
3. For a one-way act -- a dbx or SBAT revocation, a raised floor -- prove
   the recovery first on a machine of each kind it reaches.

## Steps

### A credential that renews itself

Nothing is done: a machine's TLS certificates and the intermediates
issued at every boot, and ACME certificates by their renewal
information, renew by themselves. The watch says one that did not (the
blocks watchall and lifetimes; today the runtime entry
`certificate-expiring` of `atomos-catalogue` is wired to no watcher).

### An administrator's key

1. Before the key's year ends -- every command warns from its last month
   -- run `atomos key rotate administrator` in each project you
   administer.
2. Once every project is renewed, take the key before it away: `atomos
   key retire administrator`.

### A site's root

1. From sixty days before the root ends the keyring's [expiry
   watch](../boot/atomos-keyring.md#the-expiry-watch) says each day that
   it is time, and the claim `trust:root_lasts` fails.
2. `atomos key rotate ca-root`: the root is made anew in the vault, with
   the certificates issued under it, and its public part written to the
   keys directory; the summary names every machine to build again.
3. Build and update every machine it names; each trusts or carries the
   old root until it is.
4. A new root introduced beside the old, intermediates issued under it,
   and the old retired once every machine holds the new, is the block
   lifetimes' (its item 5); until then step 2 replaces the root at once.

### The SSH host authority

1. `atomos key rotate ssh-host-authority`: the old public half is kept as
   `ssh-host-authority.previous.pub` and trusted beside the new one by
   every machine built and every client written for.
2. Build every machine, and run `atomos ssh trust` on every computer that
   reaches them.
3. `atomos key retire ssh-host-authority` ends the transition; it is
   refused while a machine still carries a certificate of the old one.
4. Where the authority's key left with somebody, rotate with `atomos key
   rotate ssh-host-authority --at-once`: the old one is trusted no longer
   from the next build on.

### A workload's generated secret

1. No age rotates it by itself: a workload's own key turns when an
   operator asks (the coordinator's ruling of 2026-12-30), as a rotation
   ends every session the workload signed with the one before. `atomos
   validate` says each one's generation and age, and advises its rotation
   past 90 days.
2. `atomos key rotate workload-secret --of <entry>` stages the next
   generation beside the active one. From then on each build of a member
   of the project's cluster moves the rotation one phase, the build's
   summary saying which: made active once every member runs an image built
   while it was staged, the workload's copies replaced one by one; the one
   before retired once every member runs an image that presents the new
   one. The command moves a phase too, and refuses one whose images are
   not out yet, naming the entry.
3. Publish every member after each phase's build. What a member runs is
   the record of the build of the version it was published last, kept
   where `atomos publish` keeps its versions: a member published from
   another keys directory (`--keys`) or never published waits the phase,
   and the build's summary says so and why. Each phase's image is a
   version of its own, as `atomos publish` refuses a second image of one
   version: `atomos lock update` before the build where the lock has not
   moved (roadmap M9.78).
4. Where the value left with somebody, rotate it the same way at once. The
   leaked value stays active until phase 2 is published and accepted until
   phase 3 is: two publications, which no command shortens -- a
   counterpart that accepts the old value is one that has not yet been
   given the new one.

### The release key's ceremony

1. The release key and its **successor** are made in the same ceremony,
   on a clean atomos image booted offline (roadmap M2.13), each as the
   cryptography standard's composite (Q-410; roadmap M2.12).
2. The successor's fingerprint is written into every release beside the
   release key's public halves (`docs/release-key-*.pem` and the release
   page's fingerprints), so that every host's `atomos` holds it.
3. The successor's private half is kept offline in a safe, apart from the
   first; it never signs an update. It alone may revoke the release key
   and name a new one in its place (D-20261227-1936-5).
4. The test release key of the test laptop signs only the test laptop's
   images, never a release. Its end is the coordinator's
   (D-20261229-0241, amending D-20261222-2202's "before 2026-12-31"),
   set by his ruling 4 of 2026-12-29 16:17: in service until 2027-01-02,
   and retired in writing that day, after the last image and after the
   owner is told.
   The same date of 2026-12-31 under "A ceremony due" and "Deadlines"
   reads so.

### The release key lost

The key is lost when its file and every copy of it are gone; nobody
else holds it.

1. The owner takes the successor out of the safe.
2. A ceremony as above makes a new release key and a new successor.
3. The successor signs one statement: the lost key revoked, the new key
   named in its place, and the new successor named; the successor that
   signed it is retired by the same statement, since it left the safe.
4. The statement is published on the web space beside the next release,
   which the new key signs, and stays published for as long as a release
   the lost key signed can be fetched.
5. **A machine that has not heard of it yet** -- a host's `atomos` that
   has not fetched the index since -- still trusts the lost key, which
   nobody holds, and finds no newer release it trusts; at its next fetch
   it reads the statement, checks it against the successor whose
   fingerprint it holds, and from then on trusts the new key and the new
   successor alone.

### The release key stolen

A suspicion is treated as a theft; nobody waits for proof.

1. The medium that held the key, and every computer the key's file was
   on, is no longer trusted: nothing more is signed with that file, and
   the owner's command is not run again until the new key is made.
   *(Amended 2026-12-30, block ownersigns: until then this step stopped
   a signer's unit on the test laptop; no signer runs there, and the key
   is the owner's file.)*
2. The owner takes the successor out of the safe, and a ceremony makes a
   new release key and a new successor.
3. The successor signs one statement: the stolen key revoked; the
   releases the stolen key signed before the theft that stay valid, each
   by its digest; the new key and the new successor named; the successor
   that signed it retired.
4. The newest release is signed again by the new key and published with
   the statement at once, with atomos's own advisory (the block
   releasepublish) saying what happened and what a machine that installed
   anything else signed by the stolen key must do.
5. **A machine that has not heard of it yet** trusts the stolen key until
   it reads the genuine statement. The thief holds the key that signs the
   index as well, so the index's expiry bounds nothing here: a thief who
   controls the machine's path -- its network, or the ordinary web space
   itself (D-20261227-1526-9) -- can serve it freshly signed indices and
   updates, and hold the statement back, for as long as that control
   lasts, and every fetch under it takes more of what the thief signed.
   The expiry only bounds a replayed or frozen index, not a stolen key.
   What ends the exposure is the successor's statement reaching the
   machine, with atomos's own advisory saying it is there (step 4). The
   thief can never take the successor away from the machine: a change of
   the keys a machine trusts is valid only under the successor's
   signature. Once it reads the statement it refuses everything the
   stolen key signed but the releases the statement names.

Reading the successor's statement and obeying its revocation is not
built: it is the block releasekeysuccessor, on the signed release index
every host checks (the block releaseindex, roadmap M2.24), and stands
before the ceremony.

### The Secure Boot keys

1. A project's db key is made by `atomos key create secure-boot-db`; its
   certificate does not expire, since firmware does not check dates
   (`atomos_engine::secure_boot`'s `NEVER`; the key Q-405): it is changed
   by rotation, never by a date.
2. A change of db or dbx reaches machines as a KEK-signed update (the
   block dbxappend, roadmap M4.32), PK and KEK themselves by the block
   bootkeysets (roadmap M8.5); a revocation is one-way, and gated on a
   recovery proven on every kind of machine it reaches.
3. Of Microsoft's certificates only what option ROMs need is kept beside
   the project's keys (Q-323) and tracked, with its successor's dates;
   nothing of Windows' own (D-20261227-1526-34).

### An upstream's or Rust's key

1. A recipe's key changed upstream is a new file in
   `crates/atomos-base-line/data/keys/` and its `sha256` in the recipe; a
   release signed by a key the recipe does not pin is a person's
   ([sources.md](sources.md)).
2. Rust's release key is anchored in
   `crates/atomos-engine/src/programs/toolchain.rs`; a change is a commit
   of its own, checked against Rust's announcement.
3. Their expiry is read by nothing today; the block lifetimes reads it
   from the key files through the engine's one OpenPGP reader.

## Checks after

- The command's summary: the machines to build again, and `atomos ssh
  trust` where it names it.
- `atomos validate` of each project: no key it names is ending unsaid.
- The claim `trust:root_lasts` holds on every machine of a site.
- The release lane checks each signature against the public halves in
  `docs/`, and a host's `atomos` checks the index (the block
  releaseindex).
- Every lifetime tested just before and after its renew-before day and
  its end, with the clock moved (the block lifetimes, decision 0412 point 7;
  in a QEMU guest with its clock set forward by the testbench's carrier).

## Automatic or a person's

| Credential | Renewal |
| --- | --- |
| a machine's TLS certificates, the intermediates, ACME certificates | automatic |
| SSH host certificates | automatic, by a build that opens the vault within the sixty days |
| an administrator's key, a site's root, the SSH host authority | a person's command |
| the release key and its successor, the Secure Boot keys | a ceremony, the owner's |
| a revocation of the release key | the owner's, by the successor |
| the test release key's retirement | the coordinator's act |

## Undo

A rotation by command keeps the key before it until it is retired
(`<key>.previous`, `ssh-host-authority.previous.pub`), so that a machine
not yet built still works. A revocation is one-way: of the release key by
the successor's statement, of a boot binary by dbx or SBAT, each taken
only after its recovery is proven.

## Records written

- the vault's entry and the keys directory's public part of a rotated
  key;
- the release key's public halves `docs/release-key-*.pem`, the release
  page's fingerprints and the successor's fingerprint in every release;
- the successor's statement, published beside the releases;
- a recipe's key file and its `sha256`; the engine's anchor of Rust's key;
- atomos's own advisory where a key was stolen.

## Signs of failure

- The keyring's expiry watch says each day from sixty days before that a
  site's root ends, and `trust:root_lasts` fails.
- `atomos validate` and every command warn of an administrator's key
  ending, and an SSH host certificate is said to be ending.
- A machine's update is refused: its manifest is older than its validity.
- The release lane's check of a signature fails against the public halves.
- A host's `atomos` refuses the index as expired, 30 days after it was
  signed (D-20261227-2253-10): no release and no renewal came in time.

## Deadlines

- an administrator's key: renewed within its year, retired once every
  project is renewed;
- a site's root: renewed within the sixty days the watch says (Q-162);
- an SSH host certificate: a build within the sixty days before its end;
- a stolen release key: revoked the same day it is suspected;
- the test release key: in service until 2027-01-02 and retired in
  writing that day (D-20261222-2202, D-20261229-0241; the coordinator's
  ruling 4 of 2026-12-29 16:17);
- the release keys made again in a ceremony before 1.0 (roadmap M2.13).

## Examples

- **Microsoft's Secure Boot certificates** of 2011 expiring in 2026, their
  successors of 2023 introduced years before (Microsoft's KB5025885): a
  trust anchor's transition announced and staged ahead.
- **Mozilla's add-on outage of 2019**: an intermediate certificate expired
  and no test had run at a future date -- the class every lifetime's test
  with the clock moved closes.
- **The SSH host authority's transition** (`atomos key rotate
  ssh-host-authority`, then `atomos key retire ssh-host-authority`): a
  successor trusted beside the old until every machine holds it.
