# The scan

`atomos scan` holds what an image's [bill of materials](manifest.md#the-bill-of-materials)
names to what is known to be vulnerable: Debian's security tracker, OSV,
NVD, CISA's catalogue of known exploited vulnerabilities (KEV) and FIRST's
scores of exploitation (EPSS). It runs where images are built, never on a
device (round 16), and reads nothing of the image but its bill. The command
is [explained in the manual](../../manual/src/concepts/the-vulnerability-scan.md);
the choices, [decision 0075](../decisions/0075-the-vulnerability-scan.md) and,
for how current a feed is, [decision 0147](../decisions/0147-a-feed-is-current-by-its-content.md).

Once the base is built from upstream releases ([decision
0300](../decisions/0300-the-exit-from-debian.md)), its components are
matched by their upstream identity, and the scan is one step of the way
[from an upstream release to a signed patch version](upstream-sources.md).

## What is matched

Debian files a vulnerability against a **source package**, and an image
holds binary packages. So the bill names, for every Debian package, its
source -- `openssl` for `libssl3t64` -- and every source it carries built
in, by its `Built-Using` -- `linux` for the signed kernel -- or linked
statically, by its `Static-Built-Using` -- the Go standard library in a Go
program, a Rust program's crates -- as the package's `pedigree.ancestors`.
The scan matches each source at each version
the image holds, and a finding names the image's packages built from it
(`binaries`) and those that carry it (`carried_by`). Only the source
packages the images hold are read of the tracker's export and OSV's
archive.

A package the bill names no source of is not guessed at: its binary name is
often not its source's. It is listed as **not assessed**, with why -- and so
is a component of a kind no feed covers yet: a container's package, a
firmware, a crate of a registry other than `crates.io`, a program
downloaded whole (`pkg:github/...`), whose Go modules the scan holds as
[below](#a-go-module) (roadmap M4.82, which takes in M4.4 under [decision
0162](../decisions/0162-one-software-advisory-step.md)). Data a program
downloads (`pkg:generic/...` of the type `data`), and a file, are no
software of their own: nothing to assess, and not listed.

**What atomos laid itself** -- its programs and trees -- is atomos, the
release that built the image, and named by no package URL; a feed could
know only what each program is built from, the crates the bill names
within it, which the scan reads as components of their own (roadmap
M4.102). A crate scoped `excluded` -- one only a procedural macro brings in,
no part of what runs -- is passed over, and so is the bill's
`formulation`, the package tooling the image was formed with and does not
hold. A program the bill says was handed with no list of its crates
(`atomos:crates` `unknown`) is not assessed either: what it runs is named
nowhere.

### A crate

Each crate the bill names -- `pkg:cargo/<name>@<version>`, of `crates.io`
where no `repository_url` names another registry and no `vcs_url` or
`download_url` a repository or an archive of its own, as purl's
specification of the type says -- is held to OSV's records of `crates.io` at each version
the image holds, once however many programs are built from it, and a
finding names those programs as what carries it (`carried_by`). OSV's
archive of the ecosystem, `crates.io/all.zip`, holds RustSec's advisories
(`RUSTSEC-...`), GitHub's of crates (`GHSA-...`) and OpenSSF's of malicious
crates (`MAL-...`): 3,356 records on 2026-12-22, four megabytes fetched
([measurement 0197](../measurements/0197-how-current-osv-s-crates-are.md),
[decision 0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)).
Each record's ranges are evaluated by the OSV schema's rules in SemVer
2.0.0's order of precedence -- a pre-release before its release, build
metadata of no weight -- read as OSV writes versions (`0.65`, two numbers,
is `0.65.0`; RustSec's first version is `0.0.0-0`). A version yanked from
`crates.io` is a version like any other: no record says it, and an image
that holds one holds its code.

One vulnerability is **one finding**, however many records name it:
RustSec's record and GitHub's of the same vulnerability name each other as
aliases, OpenSSF's names both. The finding takes the CVE a record or a
record of the same names, else RustSec's name, else GitHub's, else the
record's own; the other names are its `aliases`, and it is fixed at the
highest version a record that holds the version affected says fixes it --
by none, where one of them says no version does. A record withdrawn is
passed over. An advisory RustSec holds **informational** is no
vulnerability -- a crate unmaintained, a notice, and GitHub's record of the
same with it -- and is said as what it is, an advisory of
**maintenance**, never suppressed and never holding an image back,
whatever rating GitHub's mirror of it gives; the rating is said beside
it. Where RustSec says the crate is **unsound**, its safe code able to
break memory safety, that is a vulnerability. GitHub's assessment and
rating, and whether it is malicious or unsound, are the vulnerability's:
said by every record of it, whichever versions each covers. At which level
an image's unmaintained crates are a warning is the advisory step's word
(roadmap M4.82).

**GitHub's word and GitHub's score.** Where NVD has no CVSS of a crate's
vulnerability -- most have no CVE NVD assessed -- GitHub's record of it
rates it: by its CVSS vector where it gives one, scored as the
specification scores it, which holds an image back as NVD's score does --
and where NVD's assessment is of an older version of CVSS than GitHub's
vector, GitHub's, as a newer version supersedes an older one of NVD's
own;
by its rating alone (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`) where it gives
no vector -- 229 of GitHub's 1,556 records of crates, 26 of them critical
-- which ranks the finding and never holds an image back, a word no score
stands behind, until the advisory step settles the sources of severity.
Malicious code is critical and holds an image back whatever is said.

**A CVSS vector is scored** by `atomos_scan::cvss`: version 3.0 and 3.1 by
their base formulae and 3.1's round-up -- the base score, whatever
temporal metrics the vector names -- and version 4.0 by its MacroVectors
as FIRST's reference implementation computes them, in whole numbers and
rounded half up, every quantity of it being of tenths: the score of every
metric the vector gives, as FIRST's calculator and GitHub score it, so
that a 4.0 vector's `E:U` (no exploit reported) lowers its score where a
3.x vector's `E:U` changes none -- the two versions' own definitions. Its scores agree
with Red Hat's implementation on every one of 1,122 vectors, those of
OSV's archive of `crates.io` and 600 drawn of every metric
(`crates/atomos-scan/data/cvss/scored.tsv`); FIRST's reference, in
floating point, rounds two of them a tenth low.

An image whose every component a feed covers -- atomos's own, whose
crates are all of `crates.io` -- so scans to a verdict again (exit 0, or 4
on a finding that holds it back), as it did before its crates were named
([decisions 0075](../decisions/0075-the-vulnerability-scan.md) and 0162).

### A Go module

A program atomos downloads that is written in Go -- k3s -- is no package of
any feed's, but the bill names, nested in it, what its build information
says it links: Go's standard library (`pkg:golang/stdlib@go1.26.12`) and
every module (`pkg:golang/<path>@<version>`), each named by the module the
program requires and its package URL by the code it links at the version
linked. Each is held to OSV's records of `Go` -- Go's vulnerability
database's (`GO-...`) and GitHub's -- at each version the image holds, once
however many programs link it, a finding naming those programs as what
carries it (`carried_by`). OSV's archive of the ecosystem is `Go/all.zip`,
read by the one reader of OSV's archives, the feed `osv-go`, taken on every
scan as the crates' is. Its ranges are evaluated as a crate's, in SemVer
2.0.0's order, without Go's leading `v` as OSV writes Go's versions (a
pseudo-version is a pre-release, `+incompatible` build metadata of no
weight); one vulnerability is one finding, by its CVE, else Go's name, else
GitHub's. The standard library is held at the release of Go's the program
was built with, as OSV names Go's releases: `go1.26.12` is `1.26.12`,
`go1.22` `1.22.0`, `go1.23rc1` `1.23.0-rc.1`, the experiments a toolchain
was built with (`go1.26.12 X:boringcrypto`) no part of it.

What a program unpacks at its start is not read: k3s's download is its
launcher (`cmd/k3s`), whose build information names a handful of modules,
and its server -- containerd, Kubernetes and etcd linked in it -- runc and
the CNI plugins lie in its data archive. The bill says so beside it
(`atomos:carried`, "carried, not inventoried (M24.74)"), and the scan holds
none of them to a record until each is built from a recipe with its record
(roadmap M24.74): it says the bill's words in the member's not-assessed
line, and that gap alone keeps a member's verdict incomplete. The download
itself, `pkg:github/k3s-io/k3s`, is of no feed; it is assessed through the
modules its build information names, k3s's own main module among them,
which the bill names at the release its module pins (`Wanted::module`,
`pkg:golang/github.com/k3s-io/k3s@v1.37.4%2Bk3s1`) where the build
information says `(devel)`: Go's records of k3s itself reach it. A
downloaded program whose modules the bill does not name is of no feed, said
as such.

**A replacement is held as what is linked.** Where a program links another
version of a module in its place, the module is held at the version linked
(`github.com/cilium/ebpf v0.17.3 => v0.12.3` is 0.12.3). Where it links a
**fork** -- another module, by a path of its own, which the bill says it
replaces (`atomos:replaces`) -- the fork is held to its upstream's records
only as the table of forks maps it (`atomos_scan::forks::FORKS`), each
entry naming the fork's path, its upstream's, how its versions stand to the
upstream's and why. A fork's version is no version of the upstream's: k3s's
containerd `v2.3.8-k3s1` is containerd's 2.3.8 with k3s's patches, and as a
SemVer pre-release it comes before 2.3.8, so a fault fixed in 2.3.8 would
be found in it, a fault fixed in 2.3.9 rightly so; by the table it is held
as 2.3.8. The finding names the module, the version linked and the fork
(`fork`), and the version that fixes it as the upstream's record writes it:

| Fork | Upstream | Versions |
| --- | --- | --- |
| `github.com/k3s-io/containerd/v2` | `github.com/containerd/containerd/v2` | `v2.3.8-k3s1` is `2.3.8` |
| `github.com/k3s-io/kubernetes` | `k8s.io/kubernetes` | `v1.37.4-k3s1` is `1.37.4` |
| `github.com/k3s-io/kubernetes/staging/src/k8s.io/<module>` | `k8s.io/<module>` | Kubernetes' `v1.37.4-k3s1` is the module's `0.37.4` |
| `github.com/k3s-io/etcd/<module>` | `go.etcd.io/etcd/<module>` | `v3.7.4-k3s1` is `3.7.4` |
| `github.com/k3s-io/kube-router/v2` | `github.com/cloudnativelabs/kube-router/v2` | `-k3s<N>` taken off |
| `github.com/k3s-io/cri-tools` | `sigs.k8s.io/cri-tools` | `-k3s<N>` taken off |
| `github.com/k3s-io/klog/v2` | `k8s.io/klog/v2` | `-k3s<N>` taken off |
| `github.com/k3s-io/cadvisor/lib` | `github.com/google/cadvisor/lib` | `-k3s<N>` taken off |

A fork no entry names, one at a version its entry's rule does not map, or
one the table holds a fork of another module than the one required is not
assessed (`fork`), never matched under the upstream's name by likeness. A
module a directory of the program's own source replaces
(`atomos:directory`), and one named with no version -- the main module of a
program built from its own tree, `(devel)` -- are not assessed either
(`no_version`). What is held is the module, as OSV's ranges speak of it:
which of its packages a program imports, which Go's records name beside
their ranges, no bill says, so a finding stands for every program that
links the module.

### A package atomos built

A package atomos built itself (`pkg:deb/atomos/...`, Q-084) -- today
`atomos-openzfs` -- is no Debian package, and no feed names it. Its code is
an upstream release, though: the bill names the one it was built from, as
the component's `source-distribution` (the record's `built_from`), and
Debian packages the same upstream as a source package of its own, against
which the tracker and OSV's records file that upstream's vulnerabilities.
So the scan matches it as **that source package at the upstream release**:
`atomos-openzfs` built from OpenZFS 2.4.5 is `zfs-linux` at `2.4.5`, and a
finding names `OpenZFS` as its `upstream`. An upstream is known by its
release's address, the one its module pins by its digest
(`atomos_scan::upstream::KNOWN`); a test of the command holds every module
that builds a package to one the scan knows.

A recipe of the base line an image took above its base
(`pkg:generic/atomos/<recipe>@<version>`, roadmap M24.21; [What an image
takes of the line](recipes.md#what-an-image-takes-of-the-line)) is matched
the same way: as the source package Debian packages its upstream as, at the
recipe's version, placed as below -- the line's `glibc` at `2.41` is
`glibc` at `2.41` with `the GNU C Library` as its upstream, beside Debian's
own `libc6` of source `glibc` at its Debian version, so that an image
holding both C libraries has both watched -- the cluster member's once its
k3s stack is taken beside Debian's packages, whose watch on an image is
06-k3sfromrecipes'; no image takes the line's glibc today. Which recipe is
which source package is `atomos_scan::upstream::LINE`; a recipe it does not
name is not assessed, said apart from the packages atomos built, and one
named with no version is not assessed either, with why.

An upstream release is not a Debian version, so it is placed among
Debian's versions of its source package as **Debian's first upload of it**
would stand -- `2.4.5-1`, no patch of Debian's -- the epoch put aside, which
reorders only Debian's own versions:

| Debian fixed it at | OpenZFS 2.4.5 is | Because |
| --- | --- | --- |
| `2.4.6-1` | affected, fixable in `2.4.6` | the fix is upstream's next release |
| `2.4.5-2`, `2.4.5-1+deb13u1` | affected, unfixed | the fix is a patch of Debian's to the same release, which no release of upstream's is known to carry |
| `2.4.5-1`, `2.3.2-2` | not affected | the release holds the fix |

A version Debian repacked (`2.4.5+dfsg-1`) stands after the release, which
errs towards a finding. A package atomos built that names no release it was
built from, or one of no upstream the scan knows, is not assessed.

## Who says what

| Feed | What the scan takes of it |
| --- | --- |
| Debian's security tracker | For the image's release, trixie: each issue of each source, resolved at a version (fixable above it, not there at it or below, never there at `0`), open, or not yet looked at; its urgency, its scope, and why Debian plans no advisory. **It decides** |
| OSV, its archive of `crates.io` | RustSec's, GitHub's and OpenSSF's records of the crates the image holds, evaluated in SemVer's order: each vulnerability one finding, by its CVE, else RustSec's name; withdrawn records passed over, informational advisories but `unsound` said as maintenance (above). GitHub's CVSS vector, scored, rates a finding NVD has no CVSS of; its rating of no vector ranks one |
| OSV, its archive of `Go` | Go's and GitHub's records of the Go modules and the standard library the image's downloaded programs link, evaluated in SemVer's order as a crate's, a fork through the table of forks (above): each vulnerability one finding, by its CVE, else Go's name, else GitHub's |
| OSV, its archive of Debian | The records of the image's release, `Debian:13`, of OSV's one archive of every Debian release's (`Debian/all.zip`, below): each record's versions and ranges for that release alone, by the OSV schema's rules and dpkg's order of versions -- for an issue the tracker does not assess for that package. A record is taken as the CVE it is about: Debian's advisory (`DSA-5724-1`) and OSV's record of the tracker's (`DEBIAN-CVE-2024-6387`) name theirs as `upstream`, so that each is one finding with the tracker's, never one more. Where OSV says the version held is affected too, it is named as a source beside the tracker; its advisories are the finding's `aliases` |
| NVD | Each CVE's CVSS assessments: of the newest CVSS version any is made in, NVD's own, else the numbering authority's. Only the years the findings name are fetched; NVD's first feed, of 2002, holds the CVEs of 1999 to 2001 too |
| CISA's KEV | Whether, and since when, a CVE is known to be exploited in the wild |
| FIRST's EPSS | The probability that a CVE is exploited within thirty days, and its percentile |
| Google's listing of Chromium's releases | Each release of Stable for Linux -- its version, its milestone and when it was published -- the newest 120, asked only where an image holds a browser ([below](#how-far-the-browser-is-behind)) |

**A finding's rating** is what its sources say -- Debian's `unimportant`
negligible, whatever else is said, and malicious code critical, whatever
else is said: a crate published to attack whoever builds with it; else the
CVSS assessment's rating -- NVD's, else GitHub's scored from its vector --
else GitHub's rating of the advisory, else Debian's urgency, else unknown.
A rating is no second severity: one table (`Rating::mapped`) maps each onto
atomos's one severity -- negligible to low, unknown to medium as a
precaution (Q-479) -- and onto SARIF's `level`, OCSF's `severity_id`,
CycloneDX's `severity` and the journal's priority:

| Rating | Severity | SARIF | OCSF | CycloneDX | Journal |
| --- | --- | --- | --- | --- | --- |
| `critical` | critical | `error` | 5 | `critical` | 2 `crit` |
| `high` | high | `error` | 4 | `high` | 3 `err` |
| `medium` | medium | `warning` | 3 | `medium` | 4 `warning` |
| `low` | low | `note` | 2 | `low` | 5 `notice` |
| `negligible` | low | `none` | 1 | `none` | 6 `info` |
| `unknown` | medium | `warning` | 0 | `unknown` | 4 `warning` |

A person reads `unknown` as **not rated** -- in the summary's `Found, by
rating` row, the table's `Rating` column and the warnings (`... not rated
by its sources`) -- because nobody has rated the finding yet, and because
`unknown` on the same console is a machine's status saying a source could
not be read (decision 0302): one word, one sense (docs/cli/standard.md,
"Outcomes"). The formats keep their word: the JSON's `rating`, SARIF,
OCSF and CycloneDX say `unknown`.

A known rating's OCSF severity is its journal priority's, by the one
pairing of the two (`atomos_journal::Priority::ocsf_severity`), which a
security event shipped to a SIEM is classed by too ([decision
0356](../decisions/0356-security-events-classed-by-ocsf-over-otlp.md)): a
finding and an event of one priority are of one severity.

The findings are listed of the greatest severity first, those known to be
exploited first among one severity, then the more likely to be.

**An urgent finding** (`Vulnerability::urgent`, the one definition, the
owner's words of 2026-12-23: "KEV, CVSS >= 9, exploited, embargo lifted")
is one CISA lists as exploited in the wild, the strongest signal of risk
there is (Q-338), whatever its rating; one of a CVSS score of 9.0 or more,
NVD's or GitHub's, of whatever version of CVSS; or malicious code, its own
exploitation. The first two hold one exception, written once: **not where
the distribution's record holds it no problem of its build** -- Debian's
`unimportant` (the coordinator's ruling of 2026-12-23 on review finding
2). The advisory step has no false positives (Q-567, decision 0162), and a
listing or a score of code Debian does not build is one -- CVE-2008-3844,
Red Hat's trojaned OpenSSH, scores 9.3. Such a finding is still listed,
negligible, and the table says why it is not urgent under `Not urgent: the
distribution's word on its build`; in the JSON, its `exploited` and `cvss`
stand beside Debian's `urgency`, `unimportant`, and `urgent` does not count
it. The tracker's other word of the kind, that the release was never
affected or is fixed at the version held, makes no finding at all.
Malicious code holds no exception: the package itself is the attack,
whoever builds it. GitHub's rating alone, of no vector, makes nothing
urgent. An embargo lifted is the fourth, and no feed the scan reads says
one yet. What an urgent finding holds back is the step's to say, below.

## The software-advisory step

The scan is the one software-advisory step on the finished image ([decision
0162](../decisions/0162-one-software-advisory-step.md), roadmap M4.82): it
says each finding at one of Q-479's three levels -- **a hint holds nothing
back, a warning holds the image back until the machine's file acknowledges
it with a reason, an error holds it back whatever is written** -- each an
entry of the one catalogue of findings
([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)), and
holds no rule of its own of what fails it.

**Its level is the risk analysis's, never the source's rating alone**
(Q-338). One function (`atomos_scan::level::levelled`) levels every
vulnerability, in this order:

1. malicious code is an **error**,
   [`malicious-component`](../warnings/malicious-component.md): the
   component itself is the attack (evening item 4.9);
2. an urgent finding is a **warning** on every machine,
   [`known-vulnerability`](../warnings/known-vulnerability.md), weighed as
   critical by its own impact -- "KEV-with-fix first" (the owner's fleet
   part 4);
3. one rated `negligible` -- its distribution holds it unimportant for its
   build, or a CVSS score of 0.0 says it harms nothing -- is a **hint**, of
   low severity on every machine: there is no flaw for an exposure to
   raise;
4. one a released version mends, which the image does not hold, is a
   **warning**, [`vulnerable-package`](../warnings/vulnerable-package.md):
   a build against the archive of today takes the version;
5. any other is a **warning** where the risk analysis weighs it high or
   critical on the machine, and a **hint** below: its rating's severity
   (the table above) raised by the machine's exposure and held against its
   project's scale, in the one risk matrix of every finding ([the
   catalogue](../warnings/README.md)). The same unfixed flaw is a hint on a
   household's laptop and a warning on a large organisation's gateway.

**One finding for one root cause** (Q-617): an urgent vulnerability stands
alone, one `known-vulnerability` each, but the other warnings of one
package at one version are one `vulnerable-package`, the package and the
version its subject, its facts each vulnerability's and its severity its
most severe one's -- a kernel of hundreds of unmended flaws is one finding
to mend or to acknowledge, not hundreds, and the report lists every one.
A package of the hand list is weighed as every held finding of a
configuration is: its entry's own impact, by the same matrix
(`atomos_config::risk::judged`).

GitHub's rating of no vector, and Debian's urgency, rate a finding as a
score does where nothing else rates it: the risk analysis weighs every
rating alike, and a word no score stands behind makes nothing urgent
(decision 0287 left this to the step). The hints are said once for the
image, [`vulnerabilities-of-little-weight`](../warnings/vulnerabilities-of-little-weight.md),
and an advisory of maintenance -- a crate unmaintained, a notice -- is a
hint of its own,
[`component-unmaintained`](../warnings/component-unmaintained.md). The table
names its columns: each vulnerability's `Level`, its severity on the
machine -- `Severity on <machine>`, or `on the most exposed` where none is
named -- and the `Rating` its sources give beside, which the summary's
`Found, by rating` counts.

**The machine is named as every command names a machine of its project**,
`atomos scan --machine <name> --bill-of-materials <image>.cdx.json` (and
`--project <path>` where the project is not the working directory's), one
bill beside it: the risk
analysis reads how the internet reaches it, what it carries for others and
what it keeps, and its project's scale; its file acknowledges the step's
warnings. Without it, every finding is weighed
as on the most exposed machine of the largest project -- a warning when in
doubt (Q-479) -- and none can be acknowledged.

**An acknowledgement changes nothing of the image** (Q-567). It is written
in the machine's file with the one acknowledgement of atomos (its
`subject` -- an urgent vulnerability, its package and the version held,
`CVE-2024-6387 openssh 1:9.2p1-2`, or a package and the version held,
`zfs-linux 2.4.5`; the
`digest` of the facts it answers -- the version held, what mends each
vulnerability, whether it is urgent; and `because`), and only the step runs again: an
acknowledgement enters no step's key, so that every step, and the image,
are as they were. A warning not acknowledged stops the step, as
a held finding stops a build, each with the item to copy:

```text
error[finding-not-acknowledged]: ./gw.atomos.yaml: warning[vulnerable-package] holds the image back until it is acknowledged
 --> ./gw.atomos.yaml
  = gw: CVE-2026-6 of zfs-linux (OpenZFS 2.4.5), rated medium by its sources: 2.4.6 mends it
  = severity: low -- what is at stake on the machine, against its project's scale
  = mend it -- docs/warnings/vulnerable-package.md says how -- or acknowledge it in the machine's file, with why it is right anyway:
      acknowledge:
        - warning: vulnerable-package
          subject: zfs-linux 2.4.5
          digest: 4e5759a9600e002f75b70393f670e166ebd54b2c68afbc4e5216c9473e9a7cba
          because: <why it is right anyway>
note: the software-advisory step holds the image back: it exits with 4
```

The acknowledgement lapses the day its facts change -- a released version
that mends what had none, another version held, a listing in CISA's
catalogue or a CVSS score that reaches 9.0 -- and one that answers no finding any more is refused, by the
step alone: neither `validate` nor `build` holds a finished image to any
feed ([`acknowledged-but-not-raised`](../warnings/acknowledged-but-not-raised.md)).
Only a run that held every image whole against today's feeds refuses it:
one with an image not wholly assessed, or one that reproduces an earlier
report's feeds (`--feeds`), cannot know that nothing raises it, and keeps
it, saying how many it kept.
An error is acknowledged by no file: an acknowledgement of one is refused
at its line, as of any finding that is not held.

### How far the browser is behind

An image that holds a browser says how far it is behind the newest
security release of its maker (roadmap M4.257, decision 0162): one fact of
the image in the report, never a finding of a vulnerability. The browser is
Chromium -- Debian's package `chromium`, or a package atomos built from a
release of the project Chromium -- and its maker's releases are Google's
listing of Stable for Linux, read by the one reader of it every part of
atomos shares (`atomos_intake::chromiumdash`): Google publishes Extended
Stable for Windows and macOS alone, so Debian's Chromium of Extended
Stable is held to Stable, and every release of Stable is a release of
security fixes. The fact names the browser's version, Google's newest
release and its day, and where the browser lacks one, the first it lacks,
how many releases and milestones it lacks and the days since -- counted
to the day the listing was fetched, so that a reproduction says the same.

Its level is the one intake rule's (`atomos_intake::rule::due`), never a
threshold of its own: every release is taken a week after it is
published, and at once where a vulnerability of the browser's package is
urgent -- the one predicate of urgency, `urgent()` -- by a source other
than its maker: KEV, NVD, or a numbering authority that is not Google's
(the intake's rule 2 as amended 2026-12-30). The listing does not
say which release mends which vulnerability, so an urgent one makes every
release the browser lacks due at once; it is its own
[`known-vulnerability`](../warnings/known-vulnerability.md) as well, and
this finding the browser's distance. A browser whose first missing release
the intake still holds is a hint,
[`browser-release-pending`](../warnings/browser-release-pending.md); one
whose first missing release is past its day, or due at once, is a warning,
[`browser-behind`](../warnings/browser-behind.md), high on the machine by
the matrix, and critical where it is due at once, as every urgent finding
weighs -- a warning, as every urgent finding is, never an error: the
step's errors stay malicious code (the coordinator's ruling of
2026-12-28, point 3). The milestones the browser lacks are a fact beside
the level, no threshold of their own: a newer milestone's first release is
held a week by the intake as every release is, so an image the intake
keeps current is never held back for it (the same ruling, point 1).
A browser at Google's newest release says nothing but the fact. A version
Google's releases are not ordered by is not assessed
([`not-assessed`](../warnings/not-assessed.md)); a listing that lists no
release does not read, and the scan stops with the feed's fault, as for
any feed that does not read (exit 1).

The acknowledgement of a browser behind answers its package and version,
the milestone of Google's newest release and the urgent findings, and
lapses when one of them changes: as the browser falls a milestone further
behind, not at each of Google's weekly releases (the same ruling, point
2).

### The hand lists

Beside the feeds, two lists atomos keeps by hand, versioned with it and
reviewed with every release (decision 0162), each row a package named
exactly, never a pattern:

- **against atomos's principles**
  ([`software-against-principles`](../warnings/software-against-principles.md),
  held until acknowledged, its subject the package): the compilers and the
  languages Debian 13 ships -- `gcc`, `rustc`, `python3`, `nodejs` and the
  rest, each by the package that holds the compiler or the interpreter --
  as no compilers or languages are in an image: foreign programs run in the
  dev environments ([decision
  0300](../decisions/0300-the-exit-from-debian.md), point 12);
- **provided by atomos**: software whose job atomos already does
  (avahi-daemon beside its own mDNS reflection, Q-574). Its rows are not
  kept by hand: the conflict detection derives them (evening item 3.7), and
  the list is the slot its answer takes; it names nothing yet.

### A supplier's documents

A program a project brings by a copy may carry what its supplier says of it
-- its bill of materials, its statements on vulnerabilities -- and what a
scanner of the project's own found in it, a SARIF 2.1.0 log, attached to
the copy with `security_documents`
([files](../modules/files.md#a-suppliers-documents); [decision
0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md),
R3, R4 and R7). The image's bill names the copy and refers from it to each
document by its SHA-256; the step reads each one where the machine's
configuration names it, held to that digest -- any other bytes are not the
document the image was built with -- and joins it:

- **What a supplier declares** its copy holds enters the step's inventory
  as the copy's, beside what atomos measured, and never into the image's
  own bill: a crate of `crates.io` is matched as every crate is, declared by
  the copy's document (`declared_by`) and carried by nothing atomos
  measured -- what atomos measured and what a supplier declared are never
  one statement (R1): a crate both hold is one finding naming both origins
  apart --, a `repository_url` of another registry honoured before any of
  `crates.io`'s records is held to it; a Debian package a supplier's bill
  names is passed over, and said -- atomos inventories the image's Debian
  packages itself; a component scoped `excluded` is no part of it.
- **What a supplier declares and no feed can be held to** -- a package of an
  ecosystem the step has no feed for yet, a component named by no package
  URL -- and a document the bill refers to that the step cannot read, are
  each a finding of the document's,
  [`supplier-document-unassessed`](../warnings/supplier-document-unassessed.md),
  held until acknowledged: a document that alone would hold the image at no
  verdict is a finding of its own (R7), and the image's verdict stays what
  atomos measured.
- **What a supplier states** is said beside the finding it speaks of, in
  the report's `statements`: a statement of the copy's documents on the
  vulnerability the feeds identify the finding by -- its identifier, or an
  alias the feeds give it; never the document's own aliases (decision 0075)
  -- and for the node of the copy the finding is on: the copy, by its
  SHA-256, or a component one of its bills declares, by its package URL or
  its SHA-256, and never another part of the image that shares a package
  URL (R4): it is said beside a finding on a crate the copy's supplier
  declares, never beside one atomos measured alone. Of a copy of a tree of
  several files, a product named by one file's SHA-256 is that file, not
  the tree: no bill maps a component to a file, so it scopes no finding,
  and is said as kept out. Each says who the document says wrote it, "author
  unverified" -- no signature is checked yet (roadmap M4.111) -- and
  whether the document is bound to the copy's bytes. **No statement lowers
  a finding** here, whatever it says: a lowering statement counts only as
  R5 says (roadmap M4.108). A statement that names no node of its copy is
  kept out, and said.
- **What a scanner of the project's own found** is held run by run
  (roadmap M4.107; R2 and R7): each run of the log that leaves results
  open -- `fail`, `review` or `open` -- or did not end is one finding of
  the copy, with how many are open and of which rules.
  [`scanner-results-open`](../warnings/scanner-results-open.md), held until
  acknowledged, where the run bears on security or correctness -- unless
  every rule of its open results is tagged and neither `security` nor
  `correctness` is among the tags, and none weighs a `security-severity`
  -- or did not end; [`scanner-results-noted`](../warnings/scanner-results-noted.md),
  information, where it bears on neither. What the log suppresses itself
  is counted and stays open: a log never lowers a finding.

The table says both after the findings: **What suppliers state, beside the
findings: lowering none** -- each finding, what the statement says of it,
and whose word it is -- and **Held by a supplier's document: not assessed**
-- each document, and what it leaves unassessed or why it was not read --
and **What the project's own scanners left open**: each run, its tool and
the log, and what it leaves open.
The documents are found only where `--machine` names the image's machine,
whose file names them; without it the report says each unread. The step,
which runs with `--machine`, holds the image by every document it could
not read as by one it read.

**A bill is read as atomos's only where the record of the build beside it
names its digest** (`gw.manifest.json`'s `documents` beside `gw.cdx.json`):
what atomos writes in its own namespace -- where a copy is, how a package
came from its source -- is read from it then, and from no other. Any other
bill is a third party's, scanned as it says, with that namespace stripped
and no document of a copy's read from it, and the scan says so. This holds
a bill to the record its build left beside it -- the pair checked as the
build wrote it -- and proves nothing of who wrote either: whoever can write
both can write a pair that agrees. That is a signature's to prove (roadmap
M4.111).

**A scan that holds no verdict says so**, and exits with 3 -- never 0:

- any of an image's packages could not be assessed, or nothing of an image
  could be at all ([`not-assessed`](../warnings/not-assessed.md)) -- one
  rule for every package, whatever the reason: a bill that names no
  source package, a package atomos built from a release of no
  upstream the scan knows, a component of an ecosystem no feed covers yet;
- a feed is older than a day: confirmed current by its publisher, as a fetch
  on this machine found it, more than a day before -- or never fetched here
  at all ([`feeds-out-of-date`](../warnings/feeds-out-of-date.md));
- a feed is frozen at its source: its content older, when its publisher
  confirmed it, than the publisher ever leaves it, however recently it was
  fetched, or saying no credible moment it is of
  ([below](#how-current-a-feed-is), the same warning).

A finding that holds an image back stands above all three: 4.

| Exit | Meaning |
| --- | --- |
| 0 | Every image assessed against current feeds; nothing holds one back |
| 1 | The scan could not be made: a bill that does not read, a feed not fetched, not kept or not as kept |
| 2 | A usage error |
| 3 | No verdict on all it was given |
| 4 | A finding holds an image back |

## Fetched, held and kept

Each feed is **fetched live** (round 16), from its publisher over the one
HTTPS client -- TLS 1.3 alone, with the post-quantum key exchange, as
decision 0066 sets it (amended 2026-12-24, D-20261222-2056-2, and
2026-12-28), but where atomos approves less for a feed's host (URLhaus's
API, X25519 alone, 0066's amendment of 2026-12-29); every feed's publisher
spoke TLS 1.3 when measured on 2026-12-24 -- and asked first whether it
changed since it was kept, by its entity tag and its date. None of them is
signed by its publisher, so the scan holds what it can: NVD's feed to the
size and SHA-256 its `.meta` file says -- asked for once more where the two
disagree, since NVD may change both between the two requests -- and every
feed to the SHA-256 the scan takes itself of its bytes as its publisher
sent them, under which it is kept in the cache, `<cache>/scan`, as long as
the scan's root reaches it -- the feeds of its last fetch and of every
reproduction since ([the cache](cache.md#it-does-not-grow-without-bound))
-- and read back only if it still is. A report names every feed it took by
that digest.

A feed is written to the cache as it arrives and read from it as it is
parsed -- never held whole in memory: the readers stream, the tracker's
passes over every package the images do not hold, and OSV's archive is read
where it is kept, an entry at a time. A scan's memory is what it keeps of
the packages it matches, not the size of the feeds.

**The scan reads no feed itself** ([decision
0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md) as
amended 2027-01-01, roadmap M4.341). What a feed's publisher wrote is read
in a confined child of the scan's own, the feeds' reader: `atomos` itself
started again, one reader per document, handed the document as the file the
cache keeps it in, open for reading alone, and confined before it reads a
byte -- it opens no path, reaches no port, starts no program, writes no
file, and ends at any system call off the list its work was traced to. It
unpacks what came packed, reads each feed by that feed's reader, and
answers typed values, which the scan reads by a reader of its own and takes
only where the reader read what the scan itself took of the document
(roadmap M4.361): before each read the scan hashes the bytes the cache
holds and holds them to its own digest -- of the bytes as they came, or of
its gzip packing of JSON sent as it is -- and what a reader says a gzip
file its publisher sent unpacks to is that reader's word, kept beside the
document, held to NVD's `.meta` and to what a reader says of the same bytes
later, refused by the feed's name where it differs, and never the name of
anything the cache keeps. A JSON feed is read only where the scan's record
of how it kept it stands beside it: one kept before that record was, or
copied from another cache without it, is fetched again by a scan that
fetches and refused by its name by a reproduction. A reader that fails in
the middle of a feed -- ended by its filter, by its limits or by a fault of
its own, or answering what does not read -- costs the scan that feed, said
by the feed's name and how the reader ended, and nothing of the feed is
taken. What the scan keeps of its own beside the feeds -- the latest of
each, what it knows of a document, NVD's assessments reduced -- is kept
under the seal every step's result is kept under, and made again from the
kept feed where the seal does not hold.

| Option | What is fetched |
| --- | --- |
| (none) | Each feed that changed, over the network |
| `--feeds <report>` | Nothing: exactly the feeds an earlier `--json` report names, as they are kept here -- a **reproduction** of that report, which the same bills make exactly again, said as one ([`feeds-reproduced`](../warnings/feeds-reproduced.md)) |

There is no offline mode: round 16 rules out an offline database, and a
scan of whatever the last fetch left would be one under another name. How
current a reproduction's feeds are is this machine's knowledge -- when a
fetch here last found each current, and the moment its content was of then
-- never the report's word, so that a report handed over cannot make old
feeds look new; older than a day, the scan holds no verdict on today.

### OSV's archive of Debian

OSV publishes every record of an ecosystem in one archive under the
ecosystem's name, `Debian/all.zip`: every Debian release's, eighty-two
thousand records, 94 MB fetched and 321 MB inflated. It stopped writing an
archive of a release alone in 2024 and went on serving the last one --
`Debian:13/all.zip`, last modified on 2024-10-04 -- which the scan read
until decision 0147 and took for current. A record names the release in
each package it affects, often several releases each with its own fix, so
the scan keeps the records that affect a package of the image's release
(`Debian:13`) among those it holds, and holds each to that release's
versions alone: Debian 12's fix is never read as trixie's. Twenty packages
of a router have 22,486 records in the live archive and had 6,397 in the
frozen one ([measurement 0135](../measurements/0135-how-current-each-feed-is.md)).

### How current a feed is

A fetch, or a `304 Not Modified`, shows a document reachable, not current:
a publisher that stops writing a path and keeps serving it answers every
fetch. So a feed is held to two questions, and both must hold: did a fetch
here confirm it within a day, and is its **content** current -- dated by
what it says of itself, and no older than its publisher ever leaves it,
its freshness lifetime:

| Feed | Its content's moment | Freshness lifetime |
| --- | --- | --- |
| Debian's tracker | its `Last-Modified`, as a fetch here received it: the export says no date of its own | 2 days |
| OSV's archive of Debian | the newest `modified` of the release's records, wanted or not | 2 days |
| OSV's archive of `crates.io` | the newest `modified` of its records, wanted or not | 10 days |
| OSV's archive of `Go` | the newest `modified` of its records, wanted or not | 7 days |
| CISA's KEV | its `dateReleased` | 21 days |
| FIRST's EPSS | the `score_date` its first line names | 2 days |
| Google's listing of Chromium's releases | the newest release it lists | 28 days |
| NVD | NVD's newest publication: the `lastModifiedDate` of its feed of recent changes, rewritten every two hours, asked once by a scan that fetches -- a year's own feed changes only with its year's CVEs | 2 days |

The lifetimes are the longest each publisher was seen to leave its
content, with room for four of them ([measurement
0135](../measurements/0135-how-current-each-feed-is.md)): the tracker
changed at least every 13 hours, OSV rewrites Debian's records every
three, FIRST missed no day in a year, NVD rewrites its recent changes
every two hours; CISA releases its catalogue only when it adds to it, went
18 days without at the longest since 2022 and 26 in its first winter, so
its three weeks are a trade, not room. OSV's records of `crates.io` change
only as advisories of crates are published or mended -- several a week,
yet at most 8.8 days without in the two years to 2026-12-22, 5.5 in the
last of them -- so ten days ([measurement
0197](../measurements/0197-how-current-osv-s-crates-are.md)). Google
releases Chromium for Linux at least every 22 days since 2023-09, 19 in
the two years to 2026-12-28 -- around the turn of the year -- so four
weeks ([measurement
0479](../measurements/0479-how-often-google-releases-chromium.md)). OSV's
records of `Go` went at most 5.7 days without one published or modified in
the two years to 2026-12-30, 3.8 in the last of them, so a week
([measurement 0567](../measurements/0567-how-current-osv-s-go-is.md)). A
feed past its lifetime, or one
whose content says no credible moment -- an archive with no record of the
release, an export without a `Last-Modified`, a moment more than an hour
past this machine's clock -- holds the scan to no verdict, each said by
its own [`feeds-out-of-date`](../warnings/feeds-out-of-date.md), with what
its content says and when its publisher last confirmed it; NVD's years,
dated by one witness, are said in one. The age is the content's when its
publisher confirmed it, so that a report's feeds taken again days later
are said once to be old, not each to be frozen. The moment is recorded on
this machine with the confirmation, under the feed and the document's
digest: a reproduction is judged by it, never by the report's `dated`. An
OSV record or a CISA catalogue that says no moment, as RFC 3339 writes
one, does not read; an OSV record more than an hour ahead is passed over
in finding the release's newest; a record of another release is that
release's scan's to judge.

The claim is `scan:feed_content_age`: a feed frozen at its source holds no
verdict however recently it was fetched. Its negative counterpart holds a
verdict on content three hours old; its breaker takes the age from the
fetch alone -- each feed dated by when it was confirmed -- and the frozen
feeds pass, which the claim's tests fail on. It is tested in `verdict`'s
unit tests and end to end against a publisher frozen at 2024-10-04
(`tests/scan.rs`), fetched and then found unchanged.

The first scan fetches some hundreds of megabytes: the tracker's export is
a hundred unpacked, OSV's archive of Debian ninety-four and of `crates.io`
four, and an NVD year up to six hundred unpacked; what NVD says of each CVE is kept reduced, a few megabytes a year.

## The report

`--json` writes one answer in the one envelope of every command's answer
(`atomos_output::envelope`, roadmap M3.19) -- `{"result": ..., "findings":
[...]}`, no version or format number in it before 1.0 -- the `findings`
what the scan said beside it, each its `id`, `kind` and `text` as the
catalogue has them. Its `result` names the `feeds` -- each by `feed`,
`url`, the `sha256` and `size` of its document as its publisher sent it,
`fetched`, the `modified` and `entity_tag` its publisher said, and `dated`,
the moment its content is of as this machine knows it -- and each of the
`images`: its `bill_of_materials`, the `image` and its `sha256`, the
`release`, how many `source_packages`, `crates` and `go_modules` were
`assessed`, the `counts` of each rating and of those that are urgent
(`urgent`), the `vulnerabilities`, the `maintenance` -- each advisory of
its crates that is no vulnerability: its `id`, `aliases`, `package`,
RustSec's kind of it (`informational`: `unmaintained`, `notice`), `status`,
`fixed`, the `rating` a mirror of GitHub's gives it, `description` and
`sources` -- and what is `unassessed` -- each `component` with its `reason`
(`no_source`, `no_version`, `no_feed`, `unknown_upstream`, `unknown_line`,
`unknown_crates`, `fork`) and `why` -- and its `browsers`: each its
`browser`, `package`, `version`, Google's `channel`, its `newest` release
(`version`, `day`), the day the listing is `of`, and where it is `behind`,
the first release it lacks (`since`), the `days`, whether they are
`at_least` that, how many `releases` and `milestones`, the day it was
`due`, the `urgent` findings that make it due at once, and its `level`. A
vulnerability is:

| Member | |
| --- | --- |
| `id` | Its CVE, else RustSec's or Go's name, else GitHub's, else OSV's record's |
| `aliases` | Debian's, RustSec's, Go's, GitHub's and OpenSSF's advisories and other names of it |
| `package` | The source package, the crate or the Go module: its `ecosystem` (OSV's name, `Debian:13`, `crates.io`, `Go`), `name`, `version`, `binaries` and `carried_by` -- for a crate, the programs atomos measured built from it; for a Go module, the programs that link it, its `version` the one they link and `fork` the fork they link in its place, where they link one; `declared_by`, for a crate a copy's supplier declares, each declaration apart by its copy (`subject`) and the SHA-256 of the document (`document`) -- what a supplier declared, never what atomos measured, a crate both holds naming both; and `upstream`, the project, where the image holds an upstream release in a package atomos built (`OpenZFS`), its `version` then upstream's |
| `status` | `fixable`, `unfixed` or `undetermined` |
| `fixed` | The version that fixes it, where one does: for an upstream release, the release |
| `rating` | `critical`, `high`, `medium`, `low`, `negligible` or `unknown`, as its sources say it |
| `cvss` | Its `version`, `vector`, `score` and `source`, where NVD has one |
| `exploited` | Since when CISA knows it exploited (`added`), the `due` date it set agencies, and whether ransomware used it |
| `epss` | Its `probability` and `percentile` |
| `debian` | Debian's `urgency`, `scope` and `no_advisory` |
| `advisory` | For a crate or a Go module: GitHub's `cvss` -- `version`, `vector`, `score` (of 4.0, of every metric the vector gives), and the record it is of as its `source` -- where a record of GitHub's gives a vector, its `rating` where one gives one, and whether it is `malicious` or `unsound` |
| `description` | What it is |
| `sources` | The feeds that said the version held is affected |

The model is one for every kind a scan finds: the package's `ecosystem`
says which, so that a container's packages, a crate and a firmware are
findings of the same shape (roadmap M4.4).

## Not yet

The project by default and an image not yet built (round 16), the step
after every build (roadmap M0.34), VEX and CycloneDX output (M4.6),
container images and firmware (M4.4); RustSec's own vectors, and which of a
crate's functions an advisory names (RustSec's `affects`): a finding today
stands for every program built from the crate, whether or not it calls
them (M4.82); the feeds of the base -- endoflife.date, the projects' own
advisories, the upstream map -- moved into the one feed catalogue with one
matcher (M24.10, the brief 02-basefeed); the list "provided by atomos",
which the conflict detection derives (02-conflictadvisory); pip, npm and
Go components and loose binaries, which no bill names yet; a supplier's
statement that lowers a finding (M4.108), a signature over a supplier's
document (M4.111), SPDX and what a foreign image carries (M4.110), and the
documents of a workload's image, which no step scans yet (M5.35).
