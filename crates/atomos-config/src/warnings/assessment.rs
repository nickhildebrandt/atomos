// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about what a test or a
//! vulnerability scan could not show -- each with the text of its page: what a
//! finding of it says, why it matters and what to do ([`super`]).

entries! {
    ASSESSMENT;

    /// `build --test` built the image and could not test it (Q-185).
    NOT_TESTED = "not-tested", Test, Operational, Operation, None,
        "The image was built and not tested",
        says: "`atomos build --test` built the image and placed it, and could not test it: this \
               machine lacks what starting the machines of a test takes -- QEMU, its firmware, \
               swtpm and swtpm-tools for each machine's TPM, KVM -- or the build wrote no file a \
               machine starts from. The warning names which.\n\nIt is never acknowledged: it is \
               about one build, not about the configuration.",
        matters: "The command was asked for a test, and the image it placed is untested. A build \
                  that went on as though it had been tested would be a pass nobody earned; one \
                  that failed would throw away an image that is fine to ship (Q-185).",
        remedy: "Install what the warning names and run `atomos test` on the image, or run the \
                 build again with `--test` on a machine that has KVM.";

    /// The version a machine runs in the field, by its report, is not kept
    /// whole in its store of versions (roadmap M16.3).
    FIELD_VERSION_NOT_KEPT = "field-version-not-kept", Test, Operational, Operation, None,
        "The version a machine runs in the field is not kept whole here",
        says: "`atomos test` of a project says, before it builds, what each machine runs in the \
               field: the version its last report named, read and kept by the publication from \
               this computer that read it settled, and the finished build of that version its \
               store keeps (`<keys>/published/`). This finding says that the store does not keep \
               that version as the machine ran it:\n\n- the image kept under the version names \
               another root hash than the one the machine said its system was verified against -- \
               another image of the same inputs' moment, never taken for the version the machine \
               runs;\n- the store cannot be taken: its lock cannot be opened, or the directory is \
               not its owner's to make so;\n- the version kept does not hold together: its UKI is \
               not the one its build's record names, its record does not read or is of another \
               version, a file of its finished build is missing, its UKI names no root hash, or \
               the report kept does not read.\n\nThe finding names which, and where. A machine \
               that runs a version this computer never pushed it -- installed by its stick and not \
               yet published to, or published to from another computer -- is no finding: its \
               version becomes known here with the first publication from here, and the test says \
               so in a note.\n\nIt is never acknowledged: it is about what a store of versions \
               holds, not about the configuration.",
        matters: "A publication keeps every version it pushes whole and prunes only once the \
                  machine settled on the newest ([decision \
                  0098](../decisions/0098-versions-pushed-without-a-management-server.md)), so \
                  that the version a machine runs, once a publication from here pushed it one, is \
                  here to start -- the version before an update, which a rehearsal of the update \
                  starts the machine at (roadmap M16.3). Where it is not, there is no version \
                  before to start: nothing is built again in its place, as only the same atomos \
                  builds a record's image again, and an image built again is only the machine's \
                  where its root hash is.",
        remedy: "Take the version's directory under `published/` away, as the finding says, and \
                 publish to the machine again: the publication keeps the version it pushes whole, \
                 and the next report it reads settled names it.";

    /// The prober's claims about itself did not all hold.
    PROBER_DOUBTS_ITSELF = "prober-doubts-itself", Test, Operational, Operation, None,
        "The prober's claims about itself did not all hold",
        says: "The machine that asks a test image what only a network can answer did not hold its \
               own claims.\n\nIt is never acknowledged: it is about one build, not about the \
               configuration.",
        matters: "What it answered about the image under test may be wrong too.",
        remedy: "Read what it said, kept in the run's directory, which the warning names.";

    /// A part of an image's bill of materials the scan could not assess:
    /// a package that names no source, a component of an ecosystem the
    /// scan has no feed for yet, a package atomos built (decision 0075).
    NOT_ASSESSED = "not-assessed", Scan, Operational, Operation, None,
        "Part of an image could not be assessed for vulnerabilities",
        says: "`atomos scan` read an image's bill of materials and could not hold part of it to \
               any feed. It names how many components, and why for each \
               kind:\n\n```text\nwarning[not-assessed]: gw: 212 packages name no source package, \
               which every vulnerability of Debian's is filed against\nwarning[not-assessed]: gw: \
               1 component names no version -- of a Debian package's source package, of a crate, or \
               of a recipe of atomos's line -- which no feed can be held to: odd\nwarning[not-assessed]: gw: 3 components of an \
               ecosystem a scan has no feed for yet (roadmap M4.82): a, b, \
               c\nwarning[not-assessed]: gw: 1 package atomos built from a release of no upstream \
               a scan knows: atomos-other\nwarning[not-assessed]: gw: 1 recipe of atomos's line \
               taken above the image's base, whose upstream a scan knows no Debian source package \
               of: kbd\nwarning[not-assessed]: gw: 1 program atomos laid, whose \
               crates no list names: atomos-keyring\n```\n\nThe report lists each component under \
               `unassessed`, with its reason.\n\nIt is never acknowledged: it is about one bill of \
               materials, not about the configuration.",
        matters: "A scan that says nothing of a package has not found it safe. Wherever part of an \
                  image could not be assessed -- one rule for every package, Debian's, atomos's \
                  own and another ecosystem's -- or nothing of it could be at all, the scan \
                  **holds no verdict** and exits with 3 rather than 0: a pipeline that gates on \
                  the scan is not let through by what was never looked at ([decision \
                  0075](../decisions/0075-the-vulnerability-scan.md)). A package atomos built is \
                  assessed as the upstream release it was built from (`atomos-openzfs` as Debian's \
                  `zfs-linux`, [the scan](../build/scan.md#a-package-atomos-built)), and is said \
                  here only where that release is of no upstream a scan knows, or the bill names \
                  none.\n\nThe crates atomos's own programs are built from, which each program \
                  atomos lays into an image names within it in the bill, as `pkg:cargo` components \
                  ([the bill of materials](../build/manifest.md#the-bill-of-materials)), are held \
                  to OSV's records of `crates.io` ([the scan](../build/scan.md#a-crate), roadmap \
                  M4.117): an image of atomos's says this warning only for what else it holds. A \
                  crate of a registry other than `crates.io` is of an ecosystem no feed covers, \
                  and so is a crate built from a repository or an archive of its own (its \
                  `vcs_url` or `download_url`).",
        remedy: "For packages that name no source: the bill is none this atomos wrote, whose bill \
                 names every package's source -- and, for a package atomos built, the release it \
                 was built from; scan the bill of an image this atomos built. For components of \
                 another ecosystem -- a container's package, a firmware, a crate of another \
                 registry: nothing yet; roadmap M4.82 brings their feeds. For a program atomos \
                 laid whose crates no list names: it was handed to the build with no list beside \
                 it, as a working copy's `cargo build` makes a program; build with a release's \
                 programs, or lay their lists beside them with `ci/release-flags.sh`'s \
                 `release_lay`. For a package atomos built from a release of no upstream a scan \
                 knows: that is a fault of atomos's, which a test of its own should have caught -- \
                 report it; until it is mended, follow that upstream's advisories.\n\nA recipe of \
                 atomos's base line that an image took above its base ([what an image takes of \
                 the line](../build/recipes.md#what-an-image-takes-of-the-line)) is no package \
                 atomos built, and is said apart: it is held to the Debian source package of its \
                 upstream, which the scan's list of the line's recipes names \
                 (`atomos_scan::upstream::LINE`). One the list does not name is a fault of \
                 atomos's as well -- report it; until it is mended, follow that upstream's \
                 advisories.";

    /// A feed older than a scan takes as today's knowledge: the feeds of an
    /// earlier report, taken again (decision 0075), or a feed frozen at its
    /// source, its content older than its publisher ever leaves it
    /// (decision 0147).
    FEEDS_OUT_OF_DATE = "feeds-out-of-date", Scan, Operational, Operation, None,
        "The scan's feeds are not current",
        says: "A feed the scan took was confirmed by its publisher more than a day before the scan \
               -- what an earlier report named, taken again with `--feeds` -- or never fetched \
               here. It names the oldest:\n\n```text\nwarning[feeds-out-of-date]: \
               debian-security-tracker was last confirmed current by its publisher \
               2026-11-02T08:00:00Z, 42 days ago: the report is of what was known then\n```\n\nOr \
               a feed is frozen at its source: its content was older than its publisher ever \
               leaves it when the publisher confirmed it, however recently it was fetched -- each \
               such feed said, with the moment its content says it is of and where that is read, \
               and NVD's years, dated by one witness, in \
               one:\n\n```text\nwarning[feeds-out-of-date]: osv-debian-13's content is of \
               2024-10-04T14:58:33Z by the newest modified of its ecosystem's records, 807 days \
               before its publisher confirmed it 2026-12-20T18:46:13Z: older than the 2 days OSV's \
               archive is ever left unchanged, it is frozen at its source -- the report is of what \
               was known then\n```\n\nOr a feed's content says no credible moment it is of: none \
               at all, or one more than an hour past this machine's \
               clock:\n\n```text\nwarning[feeds-out-of-date]: debian-security-tracker's content is \
               of no credible moment by its publisher's Last-Modified: how current it is cannot be \
               told\n```\n\nIt is never acknowledged: it is about one scan's feeds, not about the \
               configuration.",
        matters: "What is known of a package changes daily: the tracker marks fixes within hours, \
                  OSV rewrites Debian's records every three, NVD and FIRST publish every day, CISA \
                  adds to its catalogue usually several times a week, went 18 days without at the \
                  longest since 2022 and 26 in its first winter. A scan of feeds a day old or more \
                  is a statement about the past, and the scan **holds no verdict** on today: it \
                  exits with 3, where it would have exited with 0, so that an old report handed to \
                  `--feeds` cannot pass a gate an assessment of today might fail (round 16: the \
                  sources are fetched live; [decision \
                  0075](../decisions/0075-the-vulnerability-scan.md)). A critical finding still \
                  exits with 4.\n\nA fetch, or a `304 Not Modified`, shows a document reachable, \
                  not current. OSV stopped writing its archive of Debian 13 on 2024-10-04 and kept \
                  serving it; the scan fetched it every day and took it for current. So each \
                  feed's content is dated by what it says of itself -- OSV's newest record of the \
                  release, CISA's release, FIRST's score date, the tracker's `Last-Modified`, \
                  NVD's newest publication -- and held to how long its publisher was ever seen to \
                  leave it, its freshness lifetime: two days, and three weeks for CISA's catalogue \
                  ([decision 0147](../decisions/0147-a-feed-is-current-by-its-content.md), \
                  [measurement 0135](../measurements/0135-how-current-each-feed-is.md)).",
        remedy: "Scan without `--feeds`: the feeds are fetched where they changed. Take an earlier \
                 report's feeds only to reproduce that report.\n\nA feed frozen at its source is \
                 the publisher's to mend, or atomos's to follow where the publisher moved it: \
                 report it. A scan cannot hold a verdict on today from a feed nobody writes any \
                 more.";

    /// A scan that took exactly the feeds an earlier report names, and
    /// fetched none: a reproduction of that report (decision 0075).
    FEEDS_REPRODUCED = "feeds-reproduced", Scan, Information, Operation, None,
        "The scan took the feeds an earlier report names, and fetched none",
        says: "`atomos scan --feeds <report>` took exactly the feeds the report names, by their \
               digests, from the cache, and asked no publisher anything. It names the report and \
               when its feeds were fetched:\n\n```text\nnote[feeds-reproduced]: the feeds of \
               gw.scan.json, fetched 2026-12-13T21:00:00Z to 2026-12-13T21:00:48Z: the same bills \
               make the same report\n```\n\nIt is never acknowledged: it says what the scan did, \
               and warns of nothing.",
        matters: "The report is a reproduction: the same bills and the same feeds make the same \
                  report, finding for finding, which is what an audit of an earlier answer asks. \
                  It is no assessment of today, and says so where it is read -- in the JSON's \
                  `warnings` as well as on the terminal -- so that nobody takes it for one. Feeds \
                  older than a day raise [`feeds-out-of-date`](feeds-out-of-date.md) beside it \
                  ([decision 0075](../decisions/0075-the-vulnerability-scan.md)).",
        remedy: "Nothing, where a reproduction was meant. For an assessment of today, scan without \
                 `--feeds`.";
}
