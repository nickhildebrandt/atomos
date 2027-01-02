// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask` that link the product -- the manual, the
//! desktop's tree, the website, the oracles' packages, the Wayland
//! protocols' code, the pinned corpora the tests read, the PDF engine's
//! corpus and its fuzz target's seeds, the Grundschutz++ catalogue's pin, a
//! release of Rust's verified, and the generated files only the product's
//! generators write -- declared in the one tree of `cargo xtask`
//! ([`crate::grammar::PROGRAM`]): the driver hands their words to
//! `atomos-manual-build`, which links the product the driver does not and
//! reads them by the same tree again (decisions 0070, 0200).

use atomos_arguments::{Argument, Arity, Command, Example, Flag, Kind, Operand, Order, Relation};

use crate::grammar::{COMMIT, INTO, OUTPUT, RELEASE, SEED, TASK_EXITS, TIER, WITHIN};

/// `build manual`: the manual's pages, with their search.
pub static BUILD_MANUAL: Command = Command {
    description: "Builds the manual's pages as HTML, with their search, which works from a copy \
                  on the disk as from the website: into manual/html beneath the target directory \
                  cargo built atomos-manual-build into, where --into names no other directory. \
                  A directory of other files outside the target directory is refused, never \
                  emptied.",
    flags: &[&INTO],
    examples: &[Example {
        line: "cargo xtask build manual",
        says: "the pages, in target/manual/html",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "manual",
        "Build the manual's pages, with their search, as the website has them",
    )
};

/// `--pages`: a manual's pages built elsewhere, followed.
pub static PAGES: Flag = Flag::long(
    "pages",
    "follow every link and anchor of the pages built in DIRECTORY, and check nothing else",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `validate manual`: the manual held as stage 2 holds it, or the pages of
/// a manual built elsewhere followed.
pub static VALIDATE_MANUAL: Command = Command {
    description: "Checks the manual as stage 2 does: every page's front matter and shape, every \
                  transcript's mark, the command reference complete, every link and anchor of \
                  the built pages, and two builds the same to the byte, built in manual/check \
                  beneath the target directory. With --pages it follows instead every link and \
                  anchor of pages built elsewhere -- the Debian package's manual unpacked, or the \
                  website -- every file a page loads or links to there, every fragment to an id, \
                  and nothing loaded from another site.",
    flags: &[&PAGES],
    examples: &[Example {
        line: "cargo xtask validate manual --pages target/site/public",
        says: "every link and anchor of the website built",
    }],
    exits: TASK_EXITS,
    ..Command::named("manual", "Check the manual as stage 2 does")
};

/// `manual update`: the pictures' pixels pinned with their words.
pub static MANUAL_UPDATE: Command = Command {
    description: "Records the pixels of every picture manual/pictures.yaml names in \
                  manual/pictures.lock, once its alt text and caption are read against it: the \
                  build then fails on a picture that changed since.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin the pixels of every picture of the manual with its words",
    )
};

/// The noun `manual`.
pub static MANUAL: Command = Command {
    commands: &[&MANUAL_UPDATE],
    ..Command::named("manual", "The atomos Manual, in manual/")
};

/// `build desktop`: the desktop's programs gathered as the image holds
/// them.
pub static BUILD_DESKTOP: Command = Command {
    description: "Gathers the desktop's internal programs -- the compositor, the wake broker, the \
                  alarm service and the Secret Service -- and the kit's apps from the target \
                  directory, the compositor from release-compositor and every other from \
                  release, with the apps' desktop entries, message catalogues, icons and \
                  settings schemas, into a tree rooted as the image is: release/desktop beneath \
                  the target directory, beside the programs, where atomos looks for it, where \
                  --into names no other directory.",
    flags: &[&INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "desktop",
        "Gather the desktop's programs into a tree rooted as the image is",
    )
};

/// `--manual`: the manual a website is built with.
pub static MANUAL_FLAG: Flag = Flag::long(
    "manual",
    "take the manual cargo xtask build manual built from DIRECTORY",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--url`: where a website is published.
pub static URL: Flag = Flag::long(
    "url",
    "write every address beneath URL, where the site is published: https:// and ending in /",
)
.takes(Argument::new("URL", Kind::Text).read_as::<String>())
.default("https://atomos.invalid/");

/// `--date`: the day a website's build is dated by.
pub static DATE: Flag = Flag::long(
    "date",
    "date the build by DATE, YYYY-MM-DD, the revision's day; security.txt expires 364 days after \
     it, and none is written without it",
)
.takes(Argument::new("DATE", Kind::Text).read_as::<String>());

/// `--impressum`: the publisher's details a website names.
pub static IMPRESSUM: Flag = Flag::long(
    "impressum",
    "take the Impressum from FILE, the publisher's details kept outside the repository, its \
     paragraphs apart by an empty line",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--draft`: a website built to look at, its gaps shown.
pub static DRAFT: Flag = Flag::long(
    "draft",
    "show a figure not measured yet as its gap rather than refuse it: a build to look at, never \
     one to publish",
);

/// `build site`: the website, ready to upload.
pub static BUILD_SITE: Command = Command {
    description: "Builds the website into one directory ready to upload -- its public/, which a \
                  static web server publishes as it is, the manual cargo xtask build manual \
                  built copied beneath it -- with each common server's headers and \
                  README-DEPLOY.txt beside it: into site beneath the target directory where \
                  --into names no other directory, the manual taken from manual/html beneath it \
                  where --manual names no other. A build with --release is one to publish: it \
                  refuses the placeholder address, a build dated by no day and one without an \
                  Impressum.",
    flags: &[
        &INTO,
        &MANUAL_FLAG,
        &RELEASE,
        &URL,
        &DATE,
        &IMPRESSUM,
        &DRAFT,
    ],
    examples: &[Example {
        line: "cargo xtask build site --draft",
        says: "the website to look at, in target/site",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "site",
        "Build the website into one directory, ready to upload",
    )
};

/// `site update`: the decisions the site's claims rest on, pinned.
pub static SITE_UPDATE: Command = Command {
    description: "Records every decision the site's claims were written from, each with its \
                  SHA-256, in site/claims.lock, once the claims are read against them.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Record the decisions the site's claims were written from",
    )
};

/// The noun `site`.
pub static SITE: Command = Command {
    commands: &[&SITE_UPDATE],
    ..Command::named(
        "site",
        "The atomos website, in site/, built with the manual",
    )
};

/// `oracle update`: the oracles' packages pinned.
pub static ORACLE_UPDATE: Command = Command {
    description: "Pins the packages ci/oracles/packages names, and what they need, from Debian's \
                  archive as it is now: written to ci/oracles/packages.lock.",
    exits: TASK_EXITS,
    ..Command::named("update", "Pin the packages the oracle tests ask")
};

/// `--lock`: the lock list of the oracles' packages.
pub static LOCK: Flag = Flag::long("lock", "lay out the packages the lock list FILE pins")
    .takes(Argument::new("FILE", Kind::Path));

/// `build oracles`: the oracles' packages laid out.
pub static BUILD_ORACLES: Command = Command {
    description: "Lays out the packages the lock list pins, each held to its SHA-256, and says \
                  where on standard output: the list ci/oracles/packages.lock where --lock names \
                  no other, laid out beneath oracles in the target directory where --into names \
                  no other directory.",
    flags: &[&LOCK, &INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "oracles",
        "Lay out the packages the lock list pins, each held to its SHA-256",
    )
};

/// The noun `oracle`.
pub static ORACLE: Command = Command {
    commands: &[&ORACLE_UPDATE],
    ..Command::named("oracle", "The Debian programs the oracle tests ask, pinned")
};

/// `protocol update`: the Wayland protocols pinned to their newest
/// releases, and their code generated again.
pub static PROTOCOL_UPDATE: Command = Command {
    description: "Pins each upstream release's newest version -- its tarball fetched from \
                  freedesktop.org and its signature held to the keys pinned -- takes each \
                  protocol's XML from it, and generates the code again, under \
                  crates/atomos-wayland-protocols/src/generated.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin each Wayland protocol's newest release, and generate the code again",
    )
};

/// The noun `protocol`.
pub static PROTOCOL: Command = Command {
    commands: &[&PROTOCOL_UPDATE],
    ..Command::named("protocol", "The Wayland protocols' code, checked in")
};

/// `corpus update`: the corpus table written again from its sources, each
/// file pinned by its SHA-256.
pub static CORPUS_UPDATE: Command = Command {
    description: "Writes the corpus table again from the sources table -- every source listed \
                  at its pinned version, every file fetched for its SHA-256 -- to \
                  crates/atomos-pdf-lab/data/corpus.tsv, where --output names no other file \
                  (decision 0254 section 8).",
    flags: &[&OUTPUT],
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin every file of the corpus's sources by its SHA-256",
    )
};

/// `build corpus`: the corpus's files fetched into a store.
pub static BUILD_CORPUS: Command = Command {
    description: "Fetches every file the corpus table pins into a store, each kept only where it \
                  is that file: the one store of the pinned corpora a host keeps, corpora in \
                  atomos's own directory of the user's cache, where --into names no other \
                  directory.",
    flags: &[&INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "corpus",
        "Fetch every file the corpus table pins into a store",
    )
};

/// `--taken`: a file of the corpora fetched already.
pub static TAKEN: Flag = Flag::long(
    "taken",
    "keep FILE, one the tables pin and fetched already, in its place in the store first",
)
.takes(Argument::new("FILE", Kind::Path));

/// `setup corpora`: the pinned corpora the tests read laid before them.
pub static SETUP_CORPORA: Command = Command {
    description: "Lays every file of the pinned corpora the tests read into one store before \
                  they run, which read them offline: every public test collection \
                  crates/atomos-suites/data/suites.tsv pins (decision 0442), and the files the \
                  PDF engine's parse-level gate reads in a tier -- every file of the gate in the \
                  release tier, the sample stage 2 reads in every other. Each is fetched by its \
                  SHA-256 where the store lacks it, and a file --taken names, fetched already, \
                  is kept in its place first. It is bounded by the bytes it fetches, or by \
                  --within where that is shorter, an hour where it is not said, and says where \
                  it stands each minute it runs on. The store -- corpora in atomos's own \
                  directory of the user's cache, one a host keeps across checkouts, where --into \
                  names no other directory -- is answered on standard output; the tests are told \
                  it in ATOMOS_CORPORA.",
    flags: &[&INTO, &TIER, &WITHIN, &TAKEN],
    examples: &[Example {
        line: "cargo xtask setup corpora --tier release",
        says: "every file of every corpus, in the user's cache",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "corpora",
        "Lay the pinned corpora the tests read, before they run",
    )
};

/// The noun `corpus`.
pub static CORPUS: Command = Command {
    commands: &[&CORPUS_UPDATE],
    ..Command::named("corpus", "The PDF engine's corpus, pinned file by file")
};

/// `picture-corpus update`: the picture library's corpus table written
/// again from its sources, each file pinned by its SHA-256.
pub static PICTURE_CORPUS_UPDATE: Command = Command {
    description: "Writes the picture library's corpus table again from its sources table and \
                  the files named one by one -- every source listed at its pinned version, \
                  every file fetched for its SHA-256 -- to \
                  crates/atomos-picture-lab/data/corpus.tsv, where --output names no other \
                  file (roadmap M22.685).",
    flags: &[&OUTPUT],
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin every file of the picture corpus's sources by its SHA-256",
    )
};

/// `build picture-corpus`: the picture library's files fetched into a
/// store.
pub static BUILD_PICTURE_CORPUS: Command = Command {
    description: "Fetches every file the picture library's corpus table pins into a store, each \
                  kept only where it is that file: picture-corpus beneath the target \
                  directory, where --into names no other directory.",
    flags: &[&INTO],
    exits: TASK_EXITS,
    ..Command::named(
        "picture-corpus",
        "Fetch every file the picture corpus table pins into a store",
    )
};

/// `picture-corpus`: the picture library's corpus, pinned file by file.
pub static PICTURE_CORPUS: Command = Command {
    commands: &[&PICTURE_CORPUS_UPDATE],
    ..Command::named(
        "picture-corpus",
        "The picture library's corpus, pinned file by file",
    )
};

/// `--store`: the store the corpus's files are fetched into.
pub static STORE: Flag = Flag::long("store", "fetch the files into the store in DIRECTORY first")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `build seeds`: the fuzz target's seeds written from the corpus.
pub static BUILD_SEEDS: Command = Command {
    description: "Writes the files of the corpus table that make seeds into the corpus of the \
                  fuzz target that reads a whole file, read_pdf_cross_reference, fetched first \
                  into the store: the one store of the pinned corpora a host keeps, where \
                  --store names no other directory.",
    flags: &[&STORE],
    exits: TASK_EXITS,
    ..Command::named(
        "seeds",
        "Write the corpus's files that make seeds into the fuzz target's corpus",
    )
};

/// `compliance update`: the Grundschutz++ catalogue pinned at a commit.
pub static COMPLIANCE_UPDATE: Command = Command {
    description: "Fetches the catalogue at the commit named, reads it as a release of the \
                  catalogue, holds the compliance data set's rows to it and writes the pin -- the \
                  commit, the document's SHA-256 and its versions -- to \
                  crates/atomos-compliance/src/grundschutz/pin.rs.",
    flags: &[&COMMIT],
    relations: &[Relation::AtLeastOne(&[&COMMIT])],
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin the Grundschutz++ catalogue at a commit of the BSI's",
    )
};

/// The noun `compliance`.
pub static COMPLIANCE: Command = Command {
    commands: &[&COMPLIANCE_UPDATE],
    ..Command::named(
        "compliance",
        "The Grundschutz++ catalogue the compliance data set maps",
    )
};

/// `validate compliance`: the pinned catalogue fetched again and held to
/// its pin, the rows to it.
pub static VALIDATE_COMPLIANCE: Command = Command {
    description: "Fetches the pinned release of the Grundschutz++ catalogue again, holds it to \
                  the pin's SHA-256 and versions, the pin to what it writes and the compliance \
                  data set's rows to the release, and counts the requirements no row maps.",
    exits: TASK_EXITS,
    ..Command::named(
        "compliance",
        "Hold the compliance data set to the pinned Grundschutz++ catalogue",
    )
};

/// `build sysroot`: atomos's sysroot laid where it is not its pins.
pub static BUILD_SYSROOT: Command = Command {
    description: "Lays the sysroot ATOMOS_SYSROOT names, unless it is every component's pin \
                  already: a component laid as its pin carried over, each other taken from the \
                  build facility's store or built, held to the lock list ci/sysroot.lock and \
                  to its pin. Whether it is, laying nothing, cargo xtask validate sysroot \
                  says.",
    exits: TASK_EXITS,
    ..Command::named("sysroot", "Lay the sysroot the programs link against")
};

/// `sysroot update`: every component built anew and pinned.
pub static SYSROOT_UPDATE: Command = Command {
    description: "Builds every component of the sysroot anew against Debian's archive as it is \
                  now, lays it, and writes the lock list ci/sysroot.lock and every pin in \
                  crates/atomos-sysroot/data from it.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Build the sysroot anew from Debian's archive, and pin it",
    )
};

/// The noun `sysroot`.
pub static SYSROOT: Command = Command {
    commands: &[&SYSROOT_UPDATE],
    ..Command::named("sysroot", "The sysroot atomos's programs link against")
};

/// `intrusion-rules update`: the ET Open rule set pinned anew.
pub static INTRUSION_RULES_UPDATE: Command = Command {
    description: "Fetches the ET Open rule set Emerging Threats publishes now, with its version \
                  and its MD5, refuses an archive the MD5 does not hold, and writes the \
                  archive, its licence texts and its pin to \
                  crates/atomos-intrusion-rules/tests/fixtures/et-open.",
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Pin the ET Open rule set Emerging Threats publishes now",
    )
};

/// `build traffic`: the corpus of atomos's own traffic generator written
/// for the pinned set (roadmap M5.255) -- written again from the tree, as
/// C.13 names every such command `build <what>`.
pub static BUILD_TRAFFIC: Command = Command {
    description: "Writes the corpus of atomos's own traffic generator for the pinned ET Open set \
                  into the directory --into names, made where it is not there: for each rule it \
                  satisfies a flow that must raise it and near misses that must not, the \
                  evasions, the manifest, the rules not satisfied and the evasions' probe rules. \
                  A directory that holds anything is refused, so that no capture of an earlier \
                  corpus is left among the new one's. Every flow's numbers are drawn from \
                  --seed, 1 where it is not named.",
    flags: &[&INTO, &SEED],
    relations: &[Relation::AtLeastOne(&[&INTO])],
    examples: &[Example {
        line: "cargo xtask build traffic --into target/traffic",
        says: "the corpus for the pinned set, in target/traffic",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "traffic",
        "Write the corpus of traffic with known answers for the pinned set",
    )
};

/// The noun `intrusion-rules`.
pub static INTRUSION_RULES: Command = Command {
    commands: &[&INTRUSION_RULES_UPDATE],
    ..Command::named(
        "intrusion-rules",
        "The pinned rule set the intrusion detection's tests read",
    )
};

/// `--sha256`: the SHA-256 a fetched file is held to.
pub static SHA256: Flag = Flag::long(
    "sha256",
    "the SHA-256 the release's tarball is held to, as its publisher says it beside the tarball",
)
.takes(Argument::new("SHA256", Kind::Text).read_as::<String>());

/// `icons update`: the icon theme the icon pack is drawn from, taken in
/// from a release (decision 0393).
pub static ICONS_UPDATE: Command = Command {
    description: "Fetches the release --release names of the Adwaita icon theme from \
                  download.gnome.org, refuses a tarball --sha256 does not hold, and writes its \
                  icons, its licence, its links and every file's SHA-256 to \
                  crates/atomos-icon-pack/theme; build generated icons then draws the pack from \
                  it.",
    flags: &[&RELEASE, &SHA256],
    relations: &[
        Relation::AtLeastOne(&[&RELEASE]),
        Relation::AtLeastOne(&[&SHA256]),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "update",
        "Take a release of the icon theme the pack is drawn from into the tree",
    )
};

/// The noun `icons`.
pub static ICONS: Command = Command {
    commands: &[&ICONS_UPDATE],
    ..Command::named("icons", "The icon theme the icon pack is drawn from")
};

/// `__sandbox`: the inside of a build sandbox, as the sysroot's build
/// starts a copy of `atomos-manual-build` under this name.
pub static SANDBOX: Command = Command {
    shown: false,
    order: Order::RequireOrder,
    operands: &[
        Operand::new(
            Argument::new("WORK", Kind::Path),
            Arity::One,
            "the directory the build and the sandbox share",
        ),
        Operand::new(
            Argument::new("COMMAND", Kind::Text).read_as::<String>(),
            Arity::Any,
            "the part to be and its words: none for the part that makes the namespace",
        ),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__sandbox",
        "Be the inside of a build sandbox, for the sysroot's build",
    )
};

/// The templates of the template engine `__engine render` renders, as
/// `atomos-manual-build` pins them and the bench counts them (its
/// `engine::ROWS`).
pub const TEMPLATE_NAMES: [&str; 3] = ["firewall", "networkmanager", "site-page"];

/// `--template`'s choice: a pinned template by its name.
pub static TEMPLATES: [&[&str]; TEMPLATE_NAMES.len()] = crate::grammar::choices(&TEMPLATE_NAMES);

/// `--template`: the pinned template rendered.
pub static TEMPLATE: Flag = Flag::long("template", "the pinned template rendered")
    .takes(Argument::new("TEMPLATE", Kind::Choice(&TEMPLATES)));

/// `__engine render`: a pinned template compiled and rendered, as the
/// bench counts the template engine's work.
pub static ENGINE_RENDER: Command = Command {
    description: "One of the template engine's templates pinned in atomos-manual-build -- the \
                  firewall's ruleset, NetworkManager's settings or the website's start page in \
                  its layout -- compiled and rendered from its text --times times, as its caller \
                  does, and the bytes the last rendering made said: what the bench counts under \
                  Valgrind's callgrind. Reads no target directory, no modules and no file.",
    flags: &[&TEMPLATE, &crate::grammar::TIMES],
    relations: &[Relation::AtLeastOne(&[&TEMPLATE])],
    exits: TASK_EXITS,
    ..Command::named(
        "render",
        "Compile and render a pinned template, for the bench to count",
    )
};

/// `__engine`: the template engine's pinned templates, for the bench.
pub static ENGINE: Command = Command {
    shown: false,
    commands: &[&ENGINE_RENDER],
    ..Command::named(
        "__engine",
        "Render the template engine's pinned templates, for the bench to count",
    )
};

/// `--signature`: the detached signature of a release's manifest.
pub static SIGNATURE: Flag = Flag::long(
    "signature",
    "the manifest's detached signature, the .asc beside it",
)
.takes(Argument::new("FILE", Kind::Path));

/// `rust-release verify`: a release of Rust's believed as its project
/// signs it.
pub static RUST_RELEASE_VERIFY: Command = Command {
    description: "Verifies a release's manifest, channel-rust-<version>.toml, by its detached \
                  signature against the Rust project's release key atomos pins, and says the \
                  release as one line of JSON: its version, the SHA-256 of the manifest and of \
                  every artefact. It reads no checkout, no target directory and no network: the \
                  toolchain snapshot's scheduled job runs a copy of atomos-manual-build so.",
    flags: &[&SIGNATURE],
    operands: &[Operand::new(
        Argument::new("MANIFEST", Kind::Path),
        Arity::One,
        "the release's manifest",
    )],
    relations: &[Relation::AtLeastOne(&[&SIGNATURE])],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Verify a release of Rust's by its signed manifest, and say it",
    )
};

/// The noun `rust-release`.
pub static RUST_RELEASE: Command = Command {
    commands: &[&RUST_RELEASE_VERIFY],
    ..Command::named(
        "rust-release",
        "A release of Rust's, as the Rust project signs it",
    )
};

/// `--driver`: a generator the driver runs itself.
pub static DRIVER: Flag = Flag::long(
    "driver",
    "a generator cargo xtask runs itself, whose rows of ci/generated.tsv are its own",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>())
.repeated();

/// The generators named, of `__generate`'s verbs.
pub const GENERATORS: Operand = Operand::new(
    Argument::new("GENERATOR", Kind::Name("generator")).read_as::<String>(),
    Arity::Any,
    "a generator to run, as a row of ci/generated.tsv names it; every one where none is named",
);

/// `__generate build`: the product's generated files written again.
pub static GENERATE_BUILD: Command = Command {
    description: "Writes again every file of ci/generated.tsv the generators named write -- \
                  every generator's where none is named -- where it differs from what its \
                  generator writes, as cargo xtask build generated hands it over.",
    flags: &[&DRIVER],
    operands: &[GENERATORS],
    exits: TASK_EXITS,
    ..Command::named("build", "Write the files the generators named write again")
};

/// `__generate verify`: the product's generated files compared.
pub static GENERATE_VERIFY: Command = Command {
    description: "Compares every file of ci/generated.tsv the generators named write -- every \
                  generator's where none is named -- with what its generator writes, writing \
                  nothing, each file that differs named, as cargo xtask validate generated \
                  hands it over.",
    flags: &[&DRIVER],
    operands: &[GENERATORS],
    exits: TASK_EXITS,
    ..Command::named("verify", "Compare the files the generators named write")
};

/// `__generate`: the generated files only `atomos-manual-build` can
/// write, as `cargo xtask build generated` and `validate generated` hand
/// them over.
pub static GENERATE: Command = Command {
    shown: false,
    commands: &[&GENERATE_BUILD, &GENERATE_VERIFY],
    ..Command::named(
        "__generate",
        "Generate the files only atomos-manual-build can, for build generated",
    )
};

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, Refusal};

    use super::{COMPLIANCE, CORPUS, GENERATE, MANUAL, ORACLE, PROTOCOL, RUST_RELEASE, SITE};
    use crate::grammar::PROGRAM;

    /// The tree's reading of `words`, the program's name not among them.
    fn read(words: &[&str]) -> Result<Asked, atomos_arguments::Error> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        atomos_arguments::read(&PROGRAM, &words, &Environment::default())
    }

    /// The command `words` name, by its words after the program's name.
    fn named(words: &[&str]) -> Vec<&'static str> {
        match read(words) {
            Ok(Asked::Run(invocation)) => invocation
                .path
                .iter()
                .skip(1)
                .map(|command| command.name)
                .collect(),
            other => panic!("{words:?}: {other:?}"),
        }
    }

    /// Verifies: CLI-001, CLI-006. Technique: partition, each command the
    /// product runs, by its words. Oracle: specification (the coordinator's
    /// ruling of 2026-12-28: what is written from the tree is `build
    /// <what>`, what judges the repository `validate <what>`, what a run on
    /// this host needs laid `setup <what>`, a pin moved a noun's `update`, a
    /// thing held to what it must be its `verify`; `__generate` hidden).
    #[test]
    fn every_command_the_product_runs_is_a_verb_and_its_object_or_a_noun_and_its_verb() {
        for words in [
            &["build", "manual"][..],
            &["validate", "manual"],
            &["manual", "update"],
            &["build", "desktop"],
            &["build", "site"],
            &["site", "update"],
            &["oracle", "update"],
            &["build", "oracles"],
            &["protocol", "update"],
            &["corpus", "update"],
            &["build", "corpus"],
            &[
                "setup", "corpora", "--tier", "release", "--within", "6300", "--taken", "f",
            ],
            &["build", "seeds"],
            &["picture-corpus", "update"],
            &["build", "picture-corpus"],
            &["compliance", "update", "--commit", "0"],
            &["validate", "compliance"],
            &["rust-release", "verify", "--signature", "m.asc", "m"],
            &["__generate", "build"],
            &["__generate", "verify"],
        ] {
            let path: Vec<&str> = words
                .iter()
                .copied()
                .take_while(|word| !word.starts_with('-'))
                .take(2)
                .collect();
            assert_eq!(named(words), path);
        }
        for noun in [
            &MANUAL,
            &SITE,
            &ORACLE,
            &PROTOCOL,
            &CORPUS,
            &COMPLIANCE,
            &RUST_RELEASE,
        ] {
            assert!(noun.shown, "{}", noun.name);
        }
        assert!(!GENERATE.shown);
    }

    /// Verifies: CLI-001, CLI-020. Technique: partition, a refusal of each
    /// kind the reader gives these commands. Oracle: specification (the
    /// reader's refusals, the usage status 3).
    #[test]
    fn a_wrong_command_line_of_the_product_s_commands_is_refused_with_the_usage_status() {
        let refused = |words: &[&str]| match read(words) {
            Err(error) => {
                assert_eq!(error.status, 3, "{words:?}");
                error.refusal
            }
            Ok(asked) => panic!("{words:?}: {asked:?}"),
        };
        // A noun alone, a word no verb takes, a flag of another command, a
        // path flag without its directory or with an empty one, a pin
        // without its commit, a manifest without its signature, a former
        // spelling.
        assert!(matches!(refused(&["manual"]), Refusal::MissingCommand));
        assert!(matches!(
            refused(&["validate", "manual", "html"]),
            Refusal::ExtraOperand(word) if word == "html"
        ));
        assert!(matches!(
            refused(&["build", "desktop", "--pages", "x"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused(&["build", "oracles", "--lock"]),
            Refusal::Scan(_)
        ));
        assert!(matches!(
            refused(&["build", "seeds", "--store", ""]),
            Refusal::InvalidArgument { of, .. } if of == "--store"
        ));
        assert!(matches!(
            refused(&["setup", "corpora", "--tier", "sample"]),
            Refusal::InvalidArgument { of, .. } if of == "--tier"
        ));
        assert!(matches!(
            refused(&["setup", "corpora", "--within", "0"]),
            Refusal::InvalidArgument { of, .. } if of == "--within"
        ));
        assert!(matches!(
            refused(&["compliance", "update"]),
            Refusal::Missing(flags) if flags == ["--commit"]
        ));
        assert!(matches!(
            refused(&["rust-release", "verify", "m"]),
            Refusal::Missing(flags) if flags == ["--signature"]
        ));
        assert!(matches!(
            refused(&["oracles", "pin"]),
            Refusal::UnknownCommand { .. }
        ));
    }

    /// Verifies: decision 0082 (as the coordinator ruled on 2026-12-27:
    /// before 1.0 no former spelling is read or warned of). Technique:
    /// partition, every former noun and verb of these commands. Oracle:
    /// specification (a word the tree does not know, refused as unknown).
    #[test]
    fn every_former_spelling_of_the_product_s_commands_is_refused_as_unknown() {
        for (reached, word) in [
            (&["manual"][..], "check"),
            (&["manual"], "links"),
            (&["manual"], "pin"),
            (&["site"], "pin"),
            (&["compliance"], "check"),
            (&[], "oracles"),
            (&[], "wayland"),
            (&[], "pdf-lab"),
            (&[], "rust"),
            (&[], "desktop"),
        ] {
            let words: Vec<std::ffi::OsString> = reached
                .iter()
                .chain([&word])
                .map(|spelled| std::ffi::OsString::from(*spelled))
                .collect();
            let error = atomos_arguments::read(
                &crate::grammar::PROGRAM,
                &words,
                &atomos_arguments::Environment::default(),
            )
            .expect_err("a former spelling is refused");
            assert!(
                matches!(
                    &error.refusal,
                    atomos_arguments::Refusal::UnknownCommand { word: refused, .. }
                        if refused.as_os_str() == std::ffi::OsStr::new(word)
                ),
                "{reached:?} {word}: {:?}",
                error.refusal
            );
        }
    }
}
