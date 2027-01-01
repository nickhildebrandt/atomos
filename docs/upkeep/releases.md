# Releases: what atomos ships

The runbook of the kind *release* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
point 9, [the maintainers' part](README.md)): each atomos release, from a
green stage 3 to a signed release on the web space, and what it means for
the machines that run atomos. What a release holds, its key and how to
check one is [the releases page](../releases.md); this page is how one is
made and kept.

**atomos is a rolling release** (the owner, 2026-12-27 19:36,
D-20261227-1936-4): the newest version is the one version. There are no
fixed releases, no long-term version and no support period per version.
Every version, a fix or a large change, is signed by itself once every
test and analysis is green (D-20261223-0229), a security fix is an
ordinary update (D-20261222-2237), and machines take updates
automatically by default (Q-620).

## Trigger

- **A green stage 3**: every stage of the release tier passed on the
  release VM for one commit of `develop`; the release build follows as
  stage 3's last step.
- **An urgent fix**: an advisory's item that a release must carry within
  its two days ([sources.md](sources.md), the security path).
- **A date**: the release index is about to expire, 30 days after it was
  signed (D-20261227-2253-10, PF5); a minimum path an old machine must
  pass through; the day of [the threat model](../threat-model.md)'s next
  review, named in its head, at most a year after its last (CONTRIBUTING
  §7a rule 13): the coordinator briefs the review, which reads every
  boundary and threat against the decisions, rows and code they name,
  takes up what the last edition left for it, and writes the days of this
  review and of the next.
- **The watch stopped**: its item table older than two of its periods
  stops the next release (the block releasegate).

## Roles

- **Stage 3's loop** on the release VM: runs the release tier on the
  newest `develop`, then the release build.
- **The release lane**: packages what stage 3 tested, asks the signer,
  checks its answer ([the release
  lane](../ci.md#a-release-built-once-and-signed-as-tested)).
- **The signer** on the test laptop: signs and does nothing else, with the
  release key the owner keeps (D-20261223-0652-2).
- **The owner**: keeps the key and its successor ([credentials.md](credentials.md)).
- **The coordinator**: judges a red or unjudged run of stage 3 and gives
  its cause an owner.

## Before

1. Stage 3 ended 0 for the commit; its run is named.
2. The release VM's host check passed: a run its host check refused is
   unjudged, never green.
3. The release set is a root of the epoch generator: until it is,
   `release request` holds the signature and ends with 2 (decision 0159's
   gap, [the releases page](../releases.md)).
4. The release tier's `contract` judged the Rust pin current
   (CONTRIBUTING §2).

## Steps

1. **Stage 3**: `cargo xtask ci --tier release` on the release VM, on the
   newest `develop`.
2. **The build**: `cargo xtask release build --environment reference
   --tested-by <run> <commit> ~/.local/state/atomos-release/builds`
   packages the programs stage 3 tested, compiling nothing; a commit built
   already is not built again.
3. **The signature**: `cargo xtask release request <commit> <build>
   /var/lib/atomos-release-sign` hands the build's `SHA256SUMS` and its
   statement to the signer, which `cargo xtask release sign` answers
   through its path unit; the lane checks every signature against the
   public halves in `docs/`.
4. **The publication**: the signed release is put on the ordinary web
   space at the owner's provider, where the website and the documentation
   lie, with no server of atomos's behind it (D-20261227-1526-9). The
   publication is the block releasedeploy's, and with it how long the web
   space keeps a release; the static release tree and atomos's own
   advisory feed are the block releasepublish's.
5. **The index**: the release is entered in the signed release index every
   host's `atomos` checks (the block releaseindex, roadmap M2.24); it
   expires 30 days after it is signed (D-20261227-2253-10, PF5). How it
   is renewed in a month without a release -- a release at least every 30
   days, or the index signed again with the one release key -- is not
   decided: the coordinator settles it. The index's 48-hour timestamp
   goes (D-20261227-1526-9).
6. **The notes**: what changed, from the interface ledger's difference,
   the departures opened and closed, the advisories fixed and the gaps the
   gate recorded (the blocks releasegate and interfaceledger; roadmap
   M2.21); not built, so no release has notes yet.

### A machine that stays behind

A rolling release makes no fix for an older version: the fix is in the
newest, and the way to it is the update.

- **A host's `atomos`** on a person's computer updates itself over HTTPS
  from the web space, automatically by default (D-20261224-0130-3); one
  that stays behind keeps working with what it has and gets no fix until
  it updates.
- **A project's machines** take a new version from their administrators,
  who build it with the newer `atomos` and publish it (`atomos publish`),
  automatically for security fixes by default (Q-620). A machine that is
  not updated runs on with its version, and each update's manifest it is
  handed is held to its own validity.
- **From 1.0**, a version and the one before work together (Q-583), so a
  machine one version behind updates directly; one further behind passes
  through the release a minimum path names, such as the one that installs
  the next signing key (the block releasegate).
- **What every view says**: atomos itself has no end of security
  support, so a view that would say one -- a dashboard's, a status's, a
  finding's -- says how far behind the newest version the machine is, and
  since when: the days between its version and the newest, and the day
  the first version after its own was published (a version is named for
  its commit's day, an image for the moment it was built, Q-325). The
  dashboards' panel is roadmap M7.13's, carried by the block
  dashboardpages; a project's own `due` findings are the block
  projectdues'. [SECURITY.md](../../SECURITY.md#supported-version) says
  the same to whoever reports a weakness.
- **What a law may ask of a product placed on the market** -- the EU
  Cyber Resilience Act's support period (Article 13(8)), its ten-year
  keeping of updates and its reporting -- binds whoever places atomos on
  the market. Whether and how atomos's publication states such a period
  is a question of the publication, the coordinator's; this page promises
  no figure.

### The security path

1. The fix lands as any change ([sources.md](sources.md)), within its two
   days, through the emergency profile of a wave once it is built (roadmap
   M24.12).
2. Stage 3 and the release follow at once: a release does not wait for a
   day of the week.
3. atomos's own advisory is published with it (the block releasepublish);
   a report under embargo is published at its end ([the security
   policy](../../SECURITY.md)).
4. Machines take it automatically (Q-620).

## Checks after

- The release lane's checks of the signer's answer: every file the one the
  lane writes from the same inputs, every signature valid against
  `docs/release-key-ed25519.pem` and `docs/release-key-mldsa87.pem`.
- `INSTALL.txt`'s commands, run on a fresh Debian 13 by the release tier.
- A host's `atomos` checks the index (the block releaseindex).
- The release gate (the block releasegate) refuses a release with an
  urgent advisory open without a VEX statement, a credential it relies on
  lapsing within the index's lifetime without a successor, a departure past
  its day, a stale watch, or notes lacking the ledger's difference or a
  recorded gap (decision 0412 point 9); not built.

## Automatic or a person's

From a green stage 3 everything is automatic: the build, the request and
the signature, by the signer on the test laptop without a button pressed
(D-20261223-0229). A person's: the owner keeps the key and its successor;
the coordinator judges a run that is red or was not judged.

## Undo

A published release is not taken back by deleting it: it is marked
withdrawn in the index (the block releaseindex), and the next release
replaces it. On a machine, a version that fails its trial falls back to
the slot before (decision 0067).

## Records written

- the release's files: `SHA256SUMS`, `CHECKS.txt`, the build's statement,
  each artefact and their signatures ([the releases page](../releases.md));
- the release VM's record of each stage-3 run and of each run it could not
  judge;
- the release index's entry; the notes; atomos's own advisory for a fix.

## Signs of failure

- Stage 3 red: its run names the stage and the test; its captures come
  home beside its log.
- Runs unjudged: the release VM's host check refused them, and no stage 3
  was judged at all.
- `release request` ends with 2: the signature is held, the epoch
  generator's root missing.
- A request the signer never took gives way to the next; the lane removes
  the signer's answers.
- A host's `atomos` refuses the index as expired.

## Deadlines

- an urgent fix: released within its two days;
- the index: renewed before it expires, 30 days after it was signed
  (D-20261227-2253-10); in a month without a release, as the coordinator
  settles;
- the threat model's review: on or before the day its head names, a year
  after the last review at most (C-THREATS-1);
- none per version: a version is replaced by the next (D-20261227-1936-4).

## Examples

None green yet. Every stage-3 run judged up to 2026-12-25 was red, and
from then the release VM's host check left its runs unjudged: before 1.0
without consequence, from 1.0 decisive, since without a green release no
fix reaches a machine.
