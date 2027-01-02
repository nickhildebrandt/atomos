// SPDX-License-Identifier: Apache-2.0

//! The workspace's tasks that link the product (decisions 0070, 0200):
//! `cargo xtask build manual`, `validate manual`, `manual update`, `build
//! desktop`, `build site`, `site update`, `oracle update`, `build oracles`,
//! `protocol update`, `setup corpora`, `corpus update`, `build corpus`,
//! `build seeds`, `picture-corpus update`, `build picture-corpus`,
//! `compliance update`, `validate compliance`,
//! `intrusion-rules update`, `icons update`, `build sysroot`, `sysroot update`,
//! `rust-release verify` and the hidden `__generate` and `__sandbox`, which
//! `cargo xtask` hands to this program, built in the product's own debug
//! profile beside the crates it links, so that the CI's driver links none
//! of them. It reads its words by the one tree of `cargo xtask`
//! (`atomos_task_grammar::grammar::PROGRAM`, its commands declared in
//! `atomos_task_grammar::manual`), so that both programs take the same
//! words and refuse the same (roadmap M3.221) -- the tree alone, not the
//! CI's driver, which this program, built for a release, never links.
//!
//! Twelve tasks: the atomos Manual (decision 0070), built from `manual/` and
//! checked, its command reference rendered from the command line's own
//! grammar; the atomos Desktop as a release lays it beside `atomos` (M12.1):
//! its programs with their desktop entries, catalogues, icons and schemas;
//! the website, built from `site/` with the manual (roadmap M14.47); the
//! Debian programs the oracle tests ask, pinned and laid out (decision
//! 0077); the Wayland protocols' checked-in code, updated to upstream's
//! newest releases (roadmap M22.74); the PDF engine's corpus, surveyed
//! from its pinned sources and fetched by its digests (decision 0254
//! section 8, roadmap M22.193); the picture library's corpus, surveyed and
//! fetched the same way into the same store (roadmap M22.685); the
//! Grundschutz++ catalogue, pinned to a
//! release of the BSI's and the compliance data set's rows checked against
//! it (roadmap M14.30); the pinned ET Open rule set the intrusion
//! detection's tests read, refreshed from Emerging Threats' archive by its
//! published MD5 (decision 0402 §7), and the corpus of atomos's own
//! traffic generator written for it (roadmap M5.255); the icon theme the
//! icon pack is drawn from, taken in from its release (decision 0393);
//! every file of the repository generated from the tree, written again or
//! compared with what its generator writes (`ci/generated.tsv`,
//! STD-STRUCT-15); a release of Rust's verified by its signed manifest,
//! for the CI's toolchain snapshot, whose scheduled job runs a copy of
//! this program outside any checkout (roadmap M0.279); and the template
//! engine's work on three templates pinned in this program, which the
//! bench runs itself, in the release's own build of this program, and
//! counts (`engine`; roadmap M0.166, measurement 0517). Those two read no
//! target directory.
//! Nothing here is shipped, and nothing here runs another program (§3): the
//! manual is built by mdBook as a library, the desktop's entries and
//! catalogues by `atomos-gettext`, the website's pages by `atomos-jinja`,
//! the packages are fetched, checked and unpacked by atomos's own engine,
//! and the protocols' code is generated and formatted by libraries.
//! Output goes into the target directory cargo built this program into,
//! where it is not told otherwise, and a task empties nothing outside it
//! that it did not make.

#![forbid(unsafe_code)]

mod compliance;
mod corpora;
mod desktop;
mod engine;
mod generated;
mod icons;
mod intrusion_rules;
mod intrusion_traffic;
mod lab;
mod manual;
mod oracles;
mod packaged;
mod pdf_lab;
mod picture_lab;
mod pictures;
mod rust;
mod site;
mod stylesheet;
mod sysroot;
mod wayland;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{Asked, Command, Environment, Invocation};
use atomos_compliance::grundschutz;
use atomos_cryptography::tls::revocation::Checked;
use atomos_modulekit::registry::Registry;
use atomos_output::Output;
use atomos_task_grammar::grammar::{self, INTO, OUTPUT, PROGRAM};
use atomos_task_grammar::manual as declared;
use atomos_task_grammar::model::{Kept, Tier};
use atomos_task_grammar::{Misread, every, operand, operands, optional, required};

/// The tasks of the workspace.
#[derive(Debug, PartialEq, Eq)]
enum WorkspaceTask {
    /// The atomos Manual, in `manual/`.
    Manual {
        /// What to do with it.
        what: ManualTask,
    },
    /// The atomos Desktop as a release lays it beside `atomos`.
    Desktop {
        /// What to do with it.
        what: DesktopTask,
    },
    /// The atomos website, in `site/`, built with the manual.
    Site {
        /// What to do with it.
        what: SiteTask,
    },
    /// The Debian programs the oracle tests ask, pinned in
    /// `ci/oracles/packages.lock`.
    Oracles {
        /// What to do with them.
        what: OraclesTask,
    },
    /// The Wayland protocols' code, checked in under
    /// `crates/atomos-wayland-protocols/src/generated`.
    Wayland {
        /// What to do with it.
        what: WaylandTask,
    },
    /// The pinned corpora the tests read, laid before them: every public
    /// test collection `crates/atomos-suites/data/suites.tsv` pins
    /// (decision 0442), and the PDF engine's corpus files the parse-level
    /// gate reads (decision 0254 section 8).
    Corpora {
        /// What to do with them.
        what: CorporaTask,
    },
    /// The PDF engine's corpus, `crates/atomos-pdf-lab/data/corpus.tsv`
    /// (decision 0254 section 8).
    PdfLab {
        /// What to do with it.
        what: PdfLabTask,
    },
    /// The picture library's corpus,
    /// `crates/atomos-picture-lab/data/corpus.tsv` (roadmap M22.685).
    PictureLab {
        /// What to do with it.
        what: PictureLabTask,
    },
    /// The Grundschutz++ catalogue the compliance data set maps, pinned in
    /// `crates/atomos-compliance/src/grundschutz/pin.rs`.
    Compliance {
        /// What to do with it.
        what: ComplianceTask,
    },
    /// The pinned ET Open rule set the intrusion detection's tests read,
    /// `crates/atomos-intrusion-rules/tests/fixtures/et-open`.
    IntrusionRules {
        /// What to do with it.
        what: IntrusionRulesTask,
    },
    /// The icon theme the icon pack is drawn from, taken into
    /// `crates/atomos-icon-pack/theme` (decision 0393).
    Icons {
        /// What to do with it.
        what: IconsTask,
    },
    /// Every file of the repository generated from the tree, as
    /// `ci/generated.tsv` names it, written again where it differs from
    /// what its generator writes.
    Generate {
        /// Write nothing: name each file that differs, and fail where any
        /// does.
        check: bool,
        /// The generators to run, by their names: `requirements`,
        /// `vocabulary`, `wayland`, `every-construct`, `s3`, `icons`. Every
        /// one where none is named.
        names: Vec<String>,
        /// A generator `cargo xtask build generated` runs itself, whose rows of
        /// the registry are its own: named by the driver as it hands over.
        driver: Vec<String>,
    },
    /// atomos's sysroot, which atomos's programs link against
    /// (`atomos-sysroot`): laid from the build facility's results, pinned
    /// in `crates/atomos-sysroot/data` and `ci/sysroot.lock`.
    Sysroot {
        /// What to do with it.
        what: SysrootTask,
    },
    /// Be the inside of a build sandbox, `__sandbox`. Not for people: the
    /// sysroot's build starts a copy of this program under this name, as
    /// `atomos build` starts one of itself (§14, §15.5).
    Sandbox {
        /// The directory the build and the sandbox share.
        work: PathBuf,
        /// The program to run inside, and its arguments, word for word.
        command: Vec<String>,
    },
}

/// What can be done with the sysroot.
#[derive(Debug, PartialEq, Eq)]
enum SysrootTask {
    /// Lay the sysroot `ATOMOS_SYSROOT` names, unless it is every
    /// component's pin already: a component laid as its pin carried over,
    /// each other taken from the facility's store or built, held to the lock
    /// list and to its pin. Whether it is, without laying, the program
    /// `atomos-sysroot-check` says (`cargo xtask validate sysroot`).
    Lay,
    /// Build every component anew against Debian's archive as it is now,
    /// lay it, and write the lock list and every pin from it.
    Pin,
}

/// What can be done with the Wayland protocols' code.
#[derive(Debug, PartialEq, Eq)]
enum WaylandTask {
    /// Pin each upstream release's newest version -- its tarball fetched
    /// from freedesktop.org and its signature held to the keys pinned --
    /// take each protocol's XML from it, and generate the code again.
    Update,
}

/// What can be done with the pinned corpora.
#[derive(Debug, PartialEq, Eq)]
enum CorporaTask {
    /// Lay every file the tables pin in the store, each fetched by its
    /// SHA-256 where the store lacks it, and say the store's place.
    Lay {
        /// The store's directory. Defaults to `corpora` in atomos's own
        /// directory of this user's cache: one store a host keeps across
        /// checkouts.
        into: Option<PathBuf>,
        /// The tier the PDF corpus gates run in, as the CI's driver names
        /// it in `ATOMOS_CI_TIER`, which the gates read: every file of the
        /// parse-level gate in the release tier, the sample stage 2 reads
        /// in every other -- none, a run by hand, lays the sample.
        tier: Option<Tier>,
        /// The longest the lay may take, in seconds: the deadline of the
        /// job that lays it, which the lay ends before, saying where it
        /// stood. Defaults to an hour.
        within: Option<u64>,
        /// A file fetched already -- the upstream watch's archive of a
        /// newer version -- kept in its place before the lay, so that it
        /// is not fetched again; it must be one the table pins.
        taken: Option<PathBuf>,
    },
}

/// What can be done with the picture library's corpus.
#[derive(Debug, PartialEq, Eq)]
enum PictureLabTask {
    /// Write the corpus table again from the sources table and the files
    /// named one by one: every source listed at its pinned version, every
    /// file fetched for its SHA-256.
    Survey {
        /// The file the table is written to. Defaults to
        /// `crates/atomos-picture-lab/data/corpus.tsv`.
        into: Option<PathBuf>,
    },
    /// Fetch every file the corpus table pins into a store, each kept only
    /// where it is that file.
    Fill {
        /// The store's directory. Defaults to the one store of the pinned
        /// corpora this host keeps, `corpora` in atomos's own directory of
        /// this user's cache, which `cargo xtask setup corpora` lays.
        into: Option<PathBuf>,
    },
}

/// What can be done with the PDF engine's corpus.
#[derive(Debug, PartialEq, Eq)]
enum PdfLabTask {
    /// Write the corpus table again from the sources table: every source
    /// listed at its pinned version, every file fetched for its SHA-256.
    Survey {
        /// The file the table is written to. Defaults to
        /// `crates/atomos-pdf-lab/data/corpus.tsv`.
        into: Option<PathBuf>,
    },
    /// Fetch every file the corpus table pins into a store, each kept only
    /// where it is that file.
    Fill {
        /// The store's directory. Defaults to the one store of the pinned
        /// corpora this host keeps, `corpora` in atomos's own directory of
        /// this user's cache, which `cargo xtask setup corpora` lays.
        into: Option<PathBuf>,
    },
    /// Write the files the corpus table makes seeds into the corpus of the
    /// fuzz target that reads a whole file, `read_pdf_cross_reference`.
    Seeds {
        /// The store they are fetched into first. Defaults to the one store
        /// of the pinned corpora this host keeps, as `fill`'s.
        store: Option<PathBuf>,
    },
}

/// What can be done with the Grundschutz++ catalogue's pin.
#[derive(Debug, PartialEq, Eq)]
enum ComplianceTask {
    /// Pin the catalogue at a commit of the BSI's repository: fetch it,
    /// read it as a release of the catalogue, hold the compliance data
    /// set's rows to it and write the pin -- the commit, the document's
    /// SHA-256 and its versions.
    Pin {
        /// The commit, its full name: forty hexadecimal digits.
        commit: String,
    },
    /// Fetch the pinned release again, hold it to the pin's SHA-256 and
    /// versions, the pin to what it writes and the rows to the release,
    /// and count the requirements no row maps.
    Check,
}

/// What can be done with the pinned ET Open rule set.
#[derive(Debug, PartialEq, Eq)]
enum IntrusionRulesTask {
    /// Fetch the set Emerging Threats publishes now, its version and its
    /// MD5, refuse an archive the MD5 does not hold, and write the
    /// archive, its licence texts and its pin.
    Refresh,
    /// Write the corpus of atomos's own traffic generator for the pinned
    /// set into a directory: for each rule it satisfies a flow that must
    /// raise it and near misses that must not, the evasions, the manifest,
    /// the rules not satisfied and the evasions' probe rules.
    Traffic {
        /// The directory, made where it is not there; one that holds
        /// anything is refused, so that no capture of an earlier corpus is
        /// left among the new one's.
        into: PathBuf,
        /// The seed every flow's numbers are drawn from, as given; 1 where
        /// none is ([`intrusion_traffic::seed`]).
        seed: Option<String>,
    },
}

impl IconsTask {
    /// The task, in the workspace at `root`.
    fn run(
        &self,
        root: &Path,
        download: oracles::Download<'_>,
        output: &Output,
    ) -> Result<(), Error> {
        let Self::Update { version, sha256 } = self;
        Ok(icons::update(root, (version, sha256), download, output)?)
    }
}

/// What can be done with the icon theme, besides drawing the pack from it
/// again (`cargo xtask build generated icons`).
#[derive(Debug, PartialEq, Eq)]
enum IconsTask {
    /// Take the release `version` of the Adwaita icon theme into the
    /// tree: its tarball fetched from download.gnome.org and held to the
    /// SHA-256 GNOME publishes beside it, its icons and its licence written
    /// as the tarball holds them, its links and every file's SHA-256
    /// recorded; then `cargo xtask build generated icons` draws the pack
    /// from it.
    Update {
        /// The release, as GNOME numbers it: `48.1`.
        version: String,
        /// Its tarball's SHA-256, as the release's `.sha256sum` says it.
        sha256: String,
    },
}

/// What can be done with the oracles' packages.
#[derive(Debug, PartialEq, Eq)]
enum OraclesTask {
    /// Pin the packages `ci/oracles/packages` names, and what they need,
    /// from Debian's archive as it is now: written to
    /// `ci/oracles/packages.lock`.
    Pin,
    /// Lay the packages the lock list pins out, each held to its SHA-256,
    /// and say where on standard output.
    Lay {
        /// The lock list. Defaults to `ci/oracles/packages.lock`.
        lock: Option<PathBuf>,
        /// The directory they are laid out beneath. Defaults to
        /// `target/oracles`.
        into: Option<PathBuf>,
    },
}

/// What can be done with the desktop.
#[derive(Debug, PartialEq, Eq)]
enum DesktopTask {
    /// Gather the desktop's internal programs -- the compositor, the wake
    /// broker, the alarm service and the Secret Service -- and the kit's
    /// apps from the target directory -- the compositor from
    /// `release-compositor`, every other from `release` -- with the apps'
    /// desktop entries, message catalogues, icons and settings schemas,
    /// into a tree rooted as the image is.
    Build {
        /// The directory the tree goes into. Defaults to
        /// `target/release/desktop`, beside the programs, where `atomos`
        /// looks for it.
        into: Option<PathBuf>,
    },
}

/// What can be done with the website.
#[derive(Debug, PartialEq, Eq)]
enum SiteTask {
    /// Build the website into one directory ready to upload -- its
    /// `public/`, which a static web server publishes as it is, the manual
    /// `cargo xtask build manual` built copied beneath it -- with each
    /// common server's headers and `README-DEPLOY.txt` beside it.
    Build {
        /// The directory the site goes into. Defaults to `target/site`.
        into: Option<PathBuf>,
        /// The manual, as `cargo xtask build manual` built it. Defaults to
        /// `target/manual/html`, where that builds it.
        manual: Option<PathBuf>,
        /// A release's directory -- its files, `SHA256SUMS` and both
        /// signatures -- for the download page to offer: a build to
        /// publish, which refuses the placeholder address, a build dated by
        /// no day and one without an Impressum.
        release: Option<PathBuf>,
        /// Where the site is published, `https://` and ending in `/`: every
        /// canonical address, the sitemap and the preview card are written
        /// beneath it. Defaults to a placeholder, `https://atomos.invalid/`.
        url: Option<String>,
        /// The day the build is dated by, `YYYY-MM-DD`: the revision's, as
        /// `ci/revision.py` states it. `security.txt` expires 364 days
        /// after it; without it, none is written.
        date: Option<String>,
        /// The Impressum: a text file of the publisher's details, kept
        /// outside the repository, its paragraphs apart by an empty line.
        impressum: Option<PathBuf>,
        /// Show a figure not measured yet as its gap, rather than refuse
        /// it: a build to look at, never one to publish.
        draft: bool,
    },
    /// Record the decisions the site's claims were written from, each with
    /// its SHA-256, in `site/claims.lock`, once the claims are read against
    /// them.
    Pin,
}

/// Why a task failed.
#[derive(Debug, thiserror::Error)]
enum Error {
    /// The manual's, or the target directory's.
    #[error(transparent)]
    Manual(#[from] manual::Error),
    /// The desktop's.
    #[error(transparent)]
    Desktop(#[from] desktop::Error),
    /// The oracles'.
    #[error(transparent)]
    Oracles(#[from] oracles::Error),
    /// The website's.
    #[error(transparent)]
    Site(#[from] site::Error),
    /// The sysroot's.
    #[error(transparent)]
    Sysroot(Box<sysroot::Error>),
    /// The inside of a build sandbox's.
    #[error("inside the build sandbox")]
    Sandboxed(#[source] atomos_engine::sandbox::Error),
    /// The Wayland protocols' code's.
    #[error(transparent)]
    Wayland(#[from] wayland::Error),
    /// The generated files'.
    #[error(transparent)]
    Generated(#[from] generated::Error),
    /// The pinned corpora's.
    #[error(transparent)]
    Corpora(#[from] corpora::Error),
    /// The PDF corpus's.
    #[error(transparent)]
    PdfLab(#[from] pdf_lab::Error),
    /// The picture corpus's.
    #[error(transparent)]
    PictureLab(#[from] picture_lab::Error),
    /// The Grundschutz++ catalogue's pin's.
    #[error(transparent)]
    Compliance(#[from] compliance::Error),
    /// A release of Rust's.
    #[error(transparent)]
    Rust(#[from] rust::Error),
    /// The pinned ET Open rule set's.
    #[error(transparent)]
    IntrusionRules(#[from] intrusion_rules::Error),
    /// The icon theme's.
    #[error(transparent)]
    Icons(#[from] icons::Error),
    /// The machine's revocation source's, which every fetch judges its
    /// host by.
    #[error("the machine's revocation source")]
    Revocation(#[source] atomos_revocation::machine::Unopened),
    /// The traffic generator's corpus's.
    #[error(transparent)]
    IntrusionTraffic(#[from] intrusion_traffic::Error),
    /// The template engine's pinned templates'.
    #[error(transparent)]
    Engine(#[from] engine::Error),
}

/// The sysroot's, boxed: it carries a whole facility's refusal.
impl From<sysroot::Error> for Error {
    fn from(error: sysroot::Error) -> Self {
        Self::Sysroot(Box::new(error))
    }
}

/// What can be done with the manual.
#[derive(Debug, PartialEq, Eq)]
enum ManualTask {
    /// Build the manual's pages: HTML, with its search, which works from a
    /// copy on the disk as from the website.
    Build {
        /// The directory the pages go into. Defaults to
        /// `target/manual/html`.
        into: Option<PathBuf>,
    },
    /// Check the manual as stage 2 does: every page's front matter and
    /// shape, every transcript's mark, the command reference complete,
    /// every link and anchor of the built pages, and two builds the same to
    /// the byte.
    Check,
    /// Record the pixels of every picture `manual/pictures.yaml` names in
    /// `manual/pictures.lock`, once its alt text and caption are read
    /// against it: the build fails on a picture that changed since.
    Pin,
    /// Follow every link and anchor of a manual built elsewhere -- the
    /// Debian package's, unpacked -- as `check` follows its own build's:
    /// every file a page loads or links to there, every fragment to an id,
    /// nothing loaded from another site.
    Links {
        /// The directory the manual's pages are in.
        directory: PathBuf,
    },
}

fn main() -> ExitCode {
    let words: Vec<OsString> = std::env::args_os().skip(1).collect();
    let read = atomos_arguments::read(&PROGRAM, &words, &Environment::of_process(&PROGRAM));
    let verbose = matches!(&read, Ok(Asked::Run(invocation)) if invocation.flag(&grammar::VERBOSE));
    let output = Output::new(verbose);
    match read {
        Ok(Asked::Run(invocation)) => ran(&invocation, &output),
        Ok(Asked::Help(path)) => {
            output.answer(&atomos_arguments::help(&PROGRAM, &path));
            ExitCode::SUCCESS
        }
        Ok(Asked::Version) => atomos_task_grammar::versioned(&output),
        Err(error) => atomos_task_grammar::refused(&error, &output),
    }
}

/// What the command `invocation` names asks of this program: a task of the
/// workspace, or a release of Rust's verified, which reads no checkout.
#[derive(Debug, PartialEq, Eq)]
enum Task {
    /// A task of the workspace, run in it beside the target directory
    /// cargo built this program into.
    Workspace(WorkspaceTask),
    /// `rust-release verify`: a release's manifest believed by its detached
    /// signature: the one task of a copy of this program outside any
    /// checkout, which reads no target directory, no modules and no
    /// network.
    Rust {
        /// The manifest.
        manifest: PathBuf,
        /// Its signature, the `.asc` beside it.
        signature: PathBuf,
    },
    /// `__engine render`: one of the template engine's templates pinned in
    /// this program compiled and rendered a number of times, as its caller
    /// does, for the bench to count: reads no target directory, no modules
    /// and no file.
    Engine {
        /// Which template.
        template: engine::Template,
        /// How many times.
        times: u32,
    },
}

/// The command `invocation` names run, where it is one of this program's,
/// what it says said through `output`: 0 where it was done, 1 where it
/// failed, is the driver's own, or was asked for a JSON document, which no
/// task answers yet -- a failure, as cargo xtask's, not the usage status:
/// `--json` is every command's flag.
fn ran(invocation: &Invocation, output: &Output) -> ExitCode {
    atomos_cli::events::listen(output);
    if invocation.flag(&grammar::JSON) {
        output.error(&format!(
            "{} answers no JSON document yet: run it without --json (CLI-041)",
            atomos_task_grammar::path_of(invocation)
        ));
        return ExitCode::from(grammar::FAILED.status);
    }
    let task = match task_of(invocation) {
        Ok(Some(task)) => task,
        Ok(None) => {
            output.error(&format!(
                "{} is a command of the CI's driver, which atomos-manual-build does not run: run \
                 it as cargo xtask",
                atomos_task_grammar::path_of(invocation)
            ));
            return ExitCode::FAILURE;
        }
        Err(error) => return atomos_task_grammar::misread(output, &error),
    };
    let task = match task {
        Task::Workspace(task) => task,
        Task::Rust {
            manifest,
            signature,
        } => {
            return said(
                rust::verify(&manifest, &signature, std::time::SystemTime::now())
                    .map(|release| output.answer(&format!("{release}\n"))),
                output,
            );
        }
        Task::Engine { template, times } => {
            return said(
                engine::rendered(template, times).map(|made| {
                    output.answer(&format!("{times} rendering(s), {made} bytes the last\n"));
                }),
                output,
            );
        }
    };
    // The inside of a build sandbox fetches nothing, and must stay one
    // thread: unshare(2) refuses a user namespace to a process of more
    // (EINVAL), so that it makes no source, whose thread would be a second.
    if let WorkspaceTask::Sandbox { work, command } = &task {
        return said(
            atomos_engine::sandbox::inside(work, command).map_err(Error::Sandboxed),
            output,
        );
    }
    // The machine's revocation source, made once in the process: every
    // host the tasks fetch from is judged by it (decision 0415).
    let checked = match atomos_revocation::machine::Machine::open() {
        Ok(source) => Checked::By(source),
        Err(unopened) => return said(Err::<(), _>(Error::Revocation(unopened)), output),
    };
    let fetcher = atomos_oci::fetch::Fetcher::alone(checked.clone());
    let download = |url: &str, most: u64| {
        fetcher
            .bytes(url, most)
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    said(
        located().map_err(Error::from).and_then(|target| {
            let registry = atomos_modules::registry().map_err(oracles::Error::Registry)?;
            run(
                &task,
                (&plain(Path::new(manual::SOURCE)), &target),
                output,
                (
                    &registry,
                    &download,
                    &fetcher,
                    &Labs::pinned(checked),
                    &oracles::images_own(),
                ),
            )
        }),
        output,
    )
}

/// The task the command `invocation` names, with what it was given, read
/// as the tree declares it; none where the command is the driver's own.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for a flag or an operand
/// than this program reads it as.
fn task_of(invocation: &Invocation) -> Result<Option<Task>, Misread> {
    match published_task(invocation)? {
        Some(task) => Ok(Some(task)),
        None => pinned_task(invocation),
    }
}

/// The task of a command that builds or checks what is published -- the
/// manual, the desktop, the website -- or none where the command is
/// another.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for a flag or an operand
/// than this program reads it as.
fn published_task(invocation: &Invocation) -> Result<Option<Task>, Misread> {
    let command = invocation.command();
    let is = |declared: &Command| std::ptr::eq(command, declared);
    let workspace = |task| Ok(Some(Task::Workspace(task)));
    if is(&declared::BUILD_MANUAL) {
        return workspace(WorkspaceTask::Manual {
            what: ManualTask::Build {
                into: optional(invocation, &INTO)?,
            },
        });
    }
    if is(&declared::VALIDATE_MANUAL) {
        let what = match optional(invocation, &declared::PAGES)? {
            Some(directory) => ManualTask::Links { directory },
            None => ManualTask::Check,
        };
        return workspace(WorkspaceTask::Manual { what });
    }
    if is(&declared::MANUAL_UPDATE) {
        return workspace(WorkspaceTask::Manual {
            what: ManualTask::Pin,
        });
    }
    if is(&declared::BUILD_DESKTOP) {
        return workspace(WorkspaceTask::Desktop {
            what: DesktopTask::Build {
                into: optional(invocation, &INTO)?,
            },
        });
    }
    if is(&declared::BUILD_SITE) {
        return workspace(WorkspaceTask::Site {
            what: SiteTask::Build {
                into: optional(invocation, &INTO)?,
                manual: optional(invocation, &declared::MANUAL_FLAG)?,
                release: optional::<String>(invocation, &grammar::RELEASE)?.map(PathBuf::from),
                url: optional(invocation, &declared::URL)?,
                date: optional(invocation, &declared::DATE)?,
                impressum: optional(invocation, &declared::IMPRESSUM)?,
                draft: invocation.flag(&declared::DRAFT),
            },
        });
    }
    if is(&declared::SITE_UPDATE) {
        return workspace(WorkspaceTask::Site {
            what: SiteTask::Pin,
        });
    }
    Ok(None)
}

/// The task of a command that pins, lays out or verifies what the
/// workspace takes from outside -- the oracles, the protocols, the corpus,
/// the catalogue, Rust's releases -- or writes what is generated; none
/// where the command is the driver's own.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for a flag or an operand
/// than this program reads it as.
fn pinned_task(invocation: &Invocation) -> Result<Option<Task>, Misread> {
    let command = invocation.command();
    let is = |declared: &Command| std::ptr::eq(command, declared);
    let workspace = |task| Ok(Some(Task::Workspace(task)));
    if is(&declared::ORACLE_UPDATE) {
        return workspace(WorkspaceTask::Oracles {
            what: OraclesTask::Pin,
        });
    }
    if is(&declared::BUILD_ORACLES) {
        return workspace(WorkspaceTask::Oracles {
            what: OraclesTask::Lay {
                lock: optional(invocation, &declared::LOCK)?,
                into: optional(invocation, &INTO)?,
            },
        });
    }
    if is(&declared::PROTOCOL_UPDATE) {
        return workspace(WorkspaceTask::Wayland {
            what: WaylandTask::Update,
        });
    }
    if let Some(task) = corpus_task(invocation)? {
        return Ok(Some(task));
    }
    if is(&declared::COMPLIANCE_UPDATE) {
        return workspace(WorkspaceTask::Compliance {
            what: ComplianceTask::Pin {
                commit: required(invocation, &grammar::COMMIT)?,
            },
        });
    }
    if is(&declared::VALIDATE_COMPLIANCE) {
        return workspace(WorkspaceTask::Compliance {
            what: ComplianceTask::Check,
        });
    }
    if is(&declared::GENERATE_BUILD) || is(&declared::GENERATE_VERIFY) {
        return workspace(WorkspaceTask::Generate {
            check: is(&declared::GENERATE_VERIFY),
            names: operands(invocation, 0)?,
            driver: every(invocation, &declared::DRIVER)?,
        });
    }
    if is(&declared::RUST_RELEASE_VERIFY) {
        return Ok(Some(Task::Rust {
            manifest: operand(invocation, 0)?,
            signature: required(invocation, &declared::SIGNATURE)?,
        }));
    }
    if is(&declared::ENGINE_RENDER) {
        let name: String = required(invocation, &declared::TEMPLATE)?;
        let times: std::num::NonZeroU32 = required(invocation, &grammar::TIMES)?;
        // The tree's choice is the templates' names: a name it takes that
        // is none is a fault of the tree.
        let Some(template) = engine::Template::named(&name) else {
            return Err(Misread::Unreadable {
                of: declared::TEMPLATE.spelled(),
                why: format!("{name} is no template of this program's"),
            });
        };
        return Ok(Some(Task::Engine {
            template,
            times: times.get(),
        }));
    }
    built_task(invocation)
}

/// The task of a command on the pinned corpora or a lab's corpus -- the
/// lay of the corpora, the PDF engine's corpus and its seeds, the picture
/// library's corpus -- or none where the command is another.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for a flag or an operand
/// than this program reads it as.
fn corpus_task(invocation: &Invocation) -> Result<Option<Task>, Misread> {
    let command = invocation.command();
    let is = |declared: &Command| std::ptr::eq(command, declared);
    let workspace = |task| Ok(Some(Task::Workspace(task)));
    if is(&declared::CORPUS_UPDATE) {
        return workspace(WorkspaceTask::PdfLab {
            what: PdfLabTask::Survey {
                into: optional(invocation, &OUTPUT)?,
            },
        });
    }
    if is(&declared::SETUP_CORPORA) {
        return workspace(WorkspaceTask::Corpora {
            what: CorporaTask::Lay {
                into: optional(invocation, &INTO)?,
                tier: optional::<Kept>(invocation, &grammar::TIER)?.and_then(|kept| kept.0),
                within: optional::<std::num::NonZeroU32>(invocation, &grammar::WITHIN)?
                    .map(|seconds| u64::from(seconds.get())),
                taken: optional(invocation, &declared::TAKEN)?,
            },
        });
    }
    if is(&declared::BUILD_CORPUS) {
        return workspace(WorkspaceTask::PdfLab {
            what: PdfLabTask::Fill {
                into: optional(invocation, &INTO)?,
            },
        });
    }
    if is(&declared::PICTURE_CORPUS_UPDATE) {
        return workspace(WorkspaceTask::PictureLab {
            what: PictureLabTask::Survey {
                into: optional(invocation, &OUTPUT)?,
            },
        });
    }
    if is(&declared::BUILD_PICTURE_CORPUS) {
        return workspace(WorkspaceTask::PictureLab {
            what: PictureLabTask::Fill {
                into: optional(invocation, &INTO)?,
            },
        });
    }
    if is(&declared::BUILD_SEEDS) {
        return workspace(WorkspaceTask::PdfLab {
            what: PdfLabTask::Seeds {
                store: optional(invocation, &declared::STORE)?,
            },
        });
    }
    Ok(None)
}

/// The task of a command that builds from the archive or fetches what the
/// intrusion detection's tests read -- the sysroot, the inside of its build
/// sandbox, the ET Open rule set -- or none where the command is another.
///
/// # Errors
///
/// [`Misread`]: the tree declares another type for a flag or an operand
/// than this program reads it as.
fn built_task(invocation: &Invocation) -> Result<Option<Task>, Misread> {
    let command = invocation.command();
    let is = |declared: &Command| std::ptr::eq(command, declared);
    let workspace = |task| Ok(Some(Task::Workspace(task)));
    if is(&declared::BUILD_SYSROOT) {
        return workspace(WorkspaceTask::Sysroot {
            what: SysrootTask::Lay,
        });
    }
    if is(&declared::SYSROOT_UPDATE) {
        return workspace(WorkspaceTask::Sysroot {
            what: SysrootTask::Pin,
        });
    }
    if is(&declared::SANDBOX) {
        return workspace(WorkspaceTask::Sandbox {
            work: operand(invocation, 0)?,
            command: operands(invocation, 1)?,
        });
    }
    if is(&declared::INTRUSION_RULES_UPDATE) {
        return workspace(WorkspaceTask::IntrusionRules {
            what: IntrusionRulesTask::Refresh,
        });
    }
    if is(&declared::ICONS_UPDATE) {
        return workspace(WorkspaceTask::Icons {
            what: IconsTask::Update {
                version: required(invocation, &grammar::RELEASE)?,
                sha256: required(invocation, &declared::SHA256)?,
            },
        });
    }
    if is(&declared::BUILD_TRAFFIC) {
        return workspace(WorkspaceTask::IntrusionRules {
            what: IntrusionRulesTask::Traffic {
                into: required(invocation, &INTO)?,
                seed: optional(invocation, &grammar::SEED)?,
            },
        });
    }
    Ok(None)
}

/// How a task ended, said: its failure in one line, as every program says
/// its last word (§5d rule 39).
fn said(ended: Result<(), impl Into<Error>>, output: &Output) -> ExitCode {
    match ended.map_err(Into::into) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The target directory this program was built into, where its output goes
/// where it is not told otherwise: the one cargo states.
fn located() -> Result<PathBuf, manual::Error> {
    // Linux names the running program from /proc/self/exe; an empty path,
    // were it not, is refused below as no program cargo built.
    let program = std::env::current_exe().unwrap_or_default();
    let stated = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from);
    target_of(&program, stated.as_deref())
}

/// The lock cargo keeps in every directory it builds programs into.
const LOCK: &str = ".cargo-lock";

/// Where `cargo xtask build manual` builds the manual, beneath the target
/// directory, and where the website takes it from unless told otherwise.
const MANUAL: &str = "manual/html";

/// The target directory cargo built `program` into: the one
/// `CARGO_TARGET_DIR` names where it is `stated` -- cargo builds there over
/// any configuration, and stage 2 sets it from `cargo metadata` -- with the
/// program in it; otherwise the directory above the profile directory the
/// program is in (`debug`, `release`), as cargo lays out every target
/// directory. That is the target directory itself, or for a build with
/// `--target` its directory for that platform: within it either way, never
/// above it.
///
/// A program is cargo's where cargo's lock, `.cargo-lock`, is beside it:
/// cargo takes it in every directory it builds programs into, at every
/// build, and keeps it there -- with a separate `build.build-dir` too. Its
/// dep-info file is no sign, as cargo leaves none beside a program it built
/// for the tests; nor is `CACHEDIR.TAG`, which cargo writes only into a
/// target directory it creates itself, never into one that was there.
fn target_of(program: &Path, stated: Option<&Path>) -> Result<PathBuf, manual::Error> {
    let refused = |why| manual::Error::Target {
        program: program.to_owned(),
        why,
    };
    let (Some(laid_out), true) = (
        program.ancestors().nth(2),
        program.with_file_name(LOCK).is_file(),
    ) else {
        return Err(refused(format!(
            "no {LOCK} is beside it, as cargo keeps in every directory it builds programs into"
        )));
    };
    match stated {
        None => Ok(laid_out.to_owned()),
        Some(stated) => match (stated.canonicalize(), program.canonicalize()) {
            (Ok(directory), Ok(real)) if real.starts_with(&directory) => Ok(directory),
            _ => Err(refused(format!(
                "it is not in {}, the target directory CARGO_TARGET_DIR names",
                stated.display()
            ))),
        },
    }
}

/// The labs whose corpora the tasks survey and fetch: the PDF engine's and
/// the picture library's.
struct Labs {
    /// The PDF engine's.
    pdf: pdf_lab::Lab,
    /// The picture library's.
    picture: picture_lab::Lab,
}

impl Labs {
    /// Both labs as they are pinned, fetched from where they are
    /// published, every host's chain judged as `checked` says.
    fn pinned(checked: Checked) -> Self {
        Self {
            pdf: pdf_lab::Lab::pinned(checked.clone()),
            picture: picture_lab::Lab::pinned(checked),
        }
    }
}

/// A task, on the manual in `source` and the workspace above it, its output
/// under `target` where it is not told where; what it pins pinned from the
/// archive the modules of `registry` describe, and what it fetches fetched
/// with `download`, or by its hash with `files`; the corpora's tasks on
/// their `labs`; the oracles pinned and laid out with the image's `own`
/// files beside their packages.
#[expect(
    clippy::too_many_lines,
    reason = "one arm a task, each a call or two, read best whole"
)]
fn run(
    task: &WorkspaceTask,
    (source, target): (&Path, &Path),
    output: &Output,
    (registry, download, files, labs, own): (
        &Registry,
        oracles::Download<'_>,
        &dyn atomos_engine::pool::Fetcher,
        &Labs,
        &[oracles::Own],
    ),
) -> Result<(), Error> {
    match task {
        WorkspaceTask::Sandbox { work, command } => {
            atomos_engine::sandbox::inside(work, command).map_err(Error::Sandboxed)
        }
        WorkspaceTask::Sysroot { what } => {
            sysroot_task(what, source, (registry, download, files), output)
        }
        WorkspaceTask::Manual { what } => match what {
            ManualTask::Build { into } => manual::build(
                source,
                &into.clone().unwrap_or_else(|| target.join(MANUAL)),
                target,
                output,
            ),
            ManualTask::Check => {
                manual::check(source, &target.join("manual/check"), target, output)
            }
            ManualTask::Pin => manual::pin(source, output),
            ManualTask::Links { directory } => manual::links(directory, output),
        }
        .map_err(Error::from),
        WorkspaceTask::Desktop { what } => match what {
            DesktopTask::Build { into } => desktop::build(
                &plain(&source.join("..")),
                &into
                    .clone()
                    .unwrap_or_else(|| target.join("release/desktop")),
                target,
                output,
            )
            .map_err(Error::from),
        },
        WorkspaceTask::Site { what } => site_task(what, source, target, output),
        WorkspaceTask::Oracles { what } => oracles_task(
            what,
            (&plain(&source.join("..")), target),
            output,
            (
                registry,
                download,
                oracles::Owned {
                    files: own,
                    fetcher: files,
                    place: &target.join(oracles::FETCHED),
                },
            ),
        ),
        WorkspaceTask::Wayland { what } => wayland_task(
            what,
            &plain(&source.join("..").join(wayland::CRATE)),
            output,
            download,
        ),
        WorkspaceTask::Corpora { what } => corpora::task(
            what,
            &corpora::Corpora::pinned(labs.pdf.scheduler.clone())?,
            cache().as_deref(),
            output,
        )
        .map_err(Error::from),
        WorkspaceTask::PdfLab { what } => pdf_lab::task(
            what,
            &labs.pdf,
            (&plain(&source.join("..")), cache().as_deref()),
            output,
        )
        .map_err(Error::from),
        WorkspaceTask::PictureLab { what } => picture_lab::task(
            what,
            &labs.picture,
            (&plain(&source.join("..")), cache().as_deref()),
            output,
        )
        .map_err(Error::from),
        WorkspaceTask::Compliance { what } => {
            let workspace = plain(&source.join(".."));
            compliance_task(what, &workspace, grundschutz::ROWS, output, download)
        }
        WorkspaceTask::Icons { what } => what.run(&plain(&source.join("..")), download, output),
        WorkspaceTask::IntrusionRules {
            what: IntrusionRulesTask::Refresh,
        } => {
            let pinned = intrusion_rules::refresh(
                &plain(&source.join("..")),
                download,
                std::time::SystemTime::now(),
            )?;
            output.note(&format!(
                "ET Open {} pinned, SHA-256 {}, its MD5 Emerging Threats' {}: run the census \
                 (`ATOMOS_BLESS=1 cargo test -p atomos-intrusion-rules --test census`) and \
                 read what it carries now",
                pinned.version, pinned.sha256, pinned.md5
            ));
            Ok(())
        }
        WorkspaceTask::IntrusionRules {
            what: IntrusionRulesTask::Traffic { into, seed },
        } => {
            let seed = intrusion_traffic::seed(seed.as_deref())?;
            let written = intrusion_traffic::write(&plain(&source.join("..")), into, seed)?;
            output.note(&intrusion_traffic::summary(&written, into));
            Ok(())
        }
        WorkspaceTask::Generate {
            check,
            names,
            driver,
        } => generate_task((*check, names, driver), &plain(&source.join("..")), output),
    }
}

/// `what` done with the website: built from the workspace `source` lies
/// in, under `target` where it is not told where, or its pins written.
fn site_task(what: &SiteTask, source: &Path, target: &Path, output: &Output) -> Result<(), Error> {
    let workspace = plain(&source.join(".."));
    match what {
        SiteTask::Build {
            into,
            manual,
            release,
            url,
            date,
            impressum,
            draft,
        } => site::build(
            &workspace,
            (
                &into.clone().unwrap_or_else(|| target.join("site")),
                &manual.clone().unwrap_or_else(|| target.join(MANUAL)),
            ),
            (
                release.as_deref(),
                &site::Settings {
                    url: url.clone(),
                    date: date.clone(),
                    impressum: impressum.clone(),
                    draft: *draft,
                },
            ),
            target,
            output,
        ),
        SiteTask::Pin => site::pin(&workspace, output),
    }
    .map_err(Error::from)
}

/// `what` done with the Grundschutz++ catalogue's pin in the workspace at
/// `workspace` and the data set's `rows`, the catalogue fetched with
/// `download`.
fn compliance_task(
    what: &ComplianceTask,
    workspace: &Path,
    rows: &[atomos_compliance::Row],
    output: &Output,
    download: oracles::Download<'_>,
) -> Result<(), Error> {
    let (done, doing) = match what {
        ComplianceTask::Pin { commit } => (
            compliance::pin(workspace, commit, rows, download),
            "pinned, its pin written",
        ),
        ComplianceTask::Check => (
            compliance::check(workspace, &grundschutz::PIN, rows, download),
            "is the pinned release, and its pin is as it writes it",
        ),
    };
    let (pinned, held) = done?;
    output.note(&format!(
        "the Grundschutz++ catalogue {} of {} requirements at {}, SHA-256 {}, {doing}; the rows \
         hold to it, {} of its requirements mapped and {} by no row",
        pinned.version,
        pinned.requirements.len(),
        pinned.commit,
        pinned.sha256,
        held.mapped,
        held.unmapped
    ));
    Ok(())
}

/// The generated files of the workspace at `workspace` that the generators
/// `named` write -- every one's where none is named, the rows of the
/// `driver`'s own generators its -- checked against their generators when
/// `check`, else written again where they differ.
fn generate_task(
    (check, named, driver): (bool, &[String], &[String]),
    workspace: &Path,
    output: &Output,
) -> Result<(), Error> {
    let asked = generated::Asked { named, driver };
    if check {
        let generators = generated::check(workspace, asked)?;
        output.note(&format!(
            "every file of {} the {generators} generator(s) write is as they write it",
            generated::REGISTRY
        ));
    } else {
        let written = generated::generate(workspace, asked)?;
        for path in &written {
            output.note(&format!("{path} written"));
        }
        if written.is_empty() {
            output.note("every generated file is as its generator writes it");
        }
    }
    Ok(())
}

/// `oracle update` and `build oracles`, in the checkout at `workspace`, laid
/// under `target` where it is not told where: pinned from the archive the
/// modules of `registry` describe and the image's `own` downloads, and
/// fetched with `download` from the mirrors [`oracles::mirrors`] names --
/// an archive of the image's own by its hash, into a file, by `own`'s
/// fetcher.
fn oracles_task(
    what: &OraclesTask,
    (workspace, target): (&Path, &Path),
    output: &Output,
    (registry, download, own): (&Registry, oracles::Download<'_>, oracles::Owned<'_>),
) -> Result<(), Error> {
    let mirrors = oracles::mirrors()?;
    match what {
        OraclesTask::Pin => {
            let lock = oracles::pin(
                workspace,
                registry,
                (download, &mirrors),
                std::time::SystemTime::now(),
                own,
            )?;
            output.note(&format!(
                "{} pins {} packages and {} downloads",
                oracles::LOCK,
                lock.packages().len(),
                lock.downloads().len()
            ));
        }
        OraclesTask::Lay { lock, into } => {
            let laid = oracles::lay(
                &lock
                    .clone()
                    .unwrap_or_else(|| workspace.join(oracles::LOCK)),
                &into.clone().unwrap_or_else(|| target.join(oracles::LAID)),
                (download, &mirrors),
                own,
            )?;
            atomos_output::say!("{}", laid.display());
        }
    }
    Ok(())
}

/// `what` done with the sysroot of the workspace above the manual at
/// `source`, its components built in this user's store from the archive
/// `registry`'s modules describe, fetched with `download` from the mirrors
/// [`oracles::mirrors`] names, or by their hash with `files`.
fn sysroot_task(
    what: &SysrootTask,
    source: &Path,
    (registry, download, files): (
        &Registry,
        oracles::Download<'_>,
        &dyn atomos_engine::pool::Fetcher,
    ),
    output: &Output,
) -> Result<(), Error> {
    let workspace = plain(&source.join(".."));
    // Needed only where a component is built: a sysroot laid needs none.
    // The store `atomos build` keeps its results in -- atomos's own
    // directory in this user's cache, as the one reader of the base
    // directories names it -- so that each serves the other where their
    // keys are one; none where no cache directory is known.
    let store = atomos_directories::Directories::of_this_process()
        .atomos(atomos_directories::Base::Cache)
        .ok();
    // Every component of the sysroot, by the recipe whose result an image
    // installs: FFmpeg's and OpenZFS's, built; libpq, Debian's packages of
    // it, installed by the modules that lay an environment from the archive.
    let laying: Vec<_> = registry
        .derived()
        .filter(|(module, _)| module.upstream().is_some())
        .map(|(module, derived)| (module.id(), derived.epoch))
        .collect();
    let libpq = |facility: &dyn atomos_modulekit::facility::Facility| {
        packaged::made(
            facility,
            &packaged::LIBPQ,
            &laying,
            &atomos_modules::apt::lay_environment,
        )
    };
    let components = [
        sysroot::FFMPEG,
        sysroot::Component {
            name: "openzfs",
            release: atomos_modules::zfs::VERSION,
            making: sysroot::Making::Facility(&atomos_modules::zfs::userland),
            room: atomos_modules::zfs::ROOM,
        },
        sysroot::Component {
            name: packaged::LIBPQ.what,
            release: packaged::LIBPQ.release,
            making: sysroot::Making::Facility(&libpq),
            room: packaged::ROOM,
        },
    ];
    let mirrors = oracles::mirrors()?;
    let with = sysroot::With {
        registry,
        store: store.as_deref(),
        download,
        mirrors: &mirrors,
        files,
        components: &components,
    };
    let root = sysroot::named()?;
    match what {
        SysrootTask::Lay => {
            let pins = atomos_sysroot::components().map_err(sysroot::Error::from)?;
            sysroot::lay((&workspace, &root), &pins, &with, output)?;
        }
        // The pins it replaces are not read: a pin of a format of before is
        // made anew, not refused.
        SysrootTask::Pin => sysroot::pin(&workspace, &root, &with, output)?,
    }
    Ok(())
}

/// `what` done with the Wayland protocols' code of the crate at `root`,
/// the workspace's own.
fn wayland_task(
    what: &WaylandTask,
    root: &Path,
    output: &Output,
    download: oracles::Download<'_>,
) -> Result<(), Error> {
    match what {
        WaylandTask::Update => {
            let updated = wayland::update(root, download, std::time::SystemTime::now())?;
            for release in &updated {
                output.note(&if release.from == release.to {
                    format!(
                        "{} {}: the protocols newly pinned from it taken",
                        release.project, release.to
                    )
                } else {
                    format!(
                        "{} {} pinned, was {}",
                        release.project, release.to, release.from
                    )
                });
            }
            if updated.is_empty() {
                output.note("every release pinned is the newest");
            }
        }
    }
    Ok(())
}

/// atomos's own directory in this user's cache, where something says
/// where it is: where a host keeps the one store of the pinned corpora
/// across checkouts (decision 0442).
fn cache() -> Option<PathBuf> {
    atomos_directories::Directories::of_this_process()
        .atomos(atomos_directories::Base::Cache)
        .ok()
}

/// A path with its `..` folded away, as a person reads it:
/// `crates/atomos-manual-build/../../manual` is `manual`.
fn plain(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir if folded.file_name().is_some() => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_output::Output;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        ComplianceTask, Error, IconsTask, IntrusionRulesTask, LOCK, ManualTask, OraclesTask,
        Registry, SiteTask, Tier, WaylandTask, WorkspaceTask, compliance_task, plain, run,
        target_of,
    };
    use crate::{desktop, icons, intrusion_rules, manual, oracles, site, sysroot, wayland};

    /// The task `words` name, read by the tree as `main` reads them: none
    /// where the command is the driver's own.
    fn task_named(words: &[&str]) -> Option<super::Task> {
        let words: Vec<std::ffi::OsString> = words.iter().map(std::ffi::OsString::from).collect();
        let read = atomos_arguments::read(
            &super::PROGRAM,
            &words,
            &atomos_arguments::Environment::default(),
        );
        let Ok(atomos_arguments::Asked::Run(invocation)) = read else {
            panic!("{words:?} is not read as a run");
        };
        super::task_of(&invocation).expect("read as the tree declares it")
    }

    /// Verifies: M3.221, CLI-001. Technique: one case per command of the
    /// manual's, the desktop's, the website's and the oracles' share of
    /// `cargo xtask`'s tree, each flag it reads given. Oracle: the task each
    /// command names, with what it was given.
    #[test]
    fn the_manual_s_desktop_s_site_s_and_oracles_commands_are_read_as_their_tasks() {
        let workspace = |task| Some(super::Task::Workspace(task));
        let path = |path: &str| Some(PathBuf::from(path));
        assert_eq!(
            task_named(&[
                "build",
                "site",
                "--into",
                "s",
                "--manual",
                "m",
                "--release",
                "r",
                "--url",
                "https://example.invalid/",
                "--date",
                "2026-12-29",
                "--impressum",
                "i",
                "--draft",
            ]),
            workspace(WorkspaceTask::Site {
                what: SiteTask::Build {
                    into: path("s"),
                    manual: path("m"),
                    release: path("r"),
                    url: Some("https://example.invalid/".to_owned()),
                    date: Some("2026-12-29".to_owned()),
                    impressum: path("i"),
                    draft: true,
                },
            })
        );
        for (words, what) in [
            (&["validate", "manual"][..], ManualTask::Check),
            (
                &["validate", "manual", "--pages", "p"],
                ManualTask::Links {
                    directory: PathBuf::from("p"),
                },
            ),
            (&["manual", "update"], ManualTask::Pin),
            // The command the mark of a built manual names (the review of
            // 2026-12-29, finding 5).
            (manual::BUILT_BY, ManualTask::Build { into: None }),
        ] {
            assert_eq!(
                task_named(words),
                workspace(WorkspaceTask::Manual { what }),
                "{words:?}"
            );
        }
        assert_eq!(
            task_named(&["build", "desktop", "--into", "d"]),
            workspace(WorkspaceTask::Desktop {
                what: super::DesktopTask::Build { into: path("d") },
            })
        );
        assert_eq!(
            task_named(&["site", "update"]),
            workspace(WorkspaceTask::Site {
                what: SiteTask::Pin
            })
        );
        assert_eq!(
            task_named(&["oracle", "update"]),
            workspace(WorkspaceTask::Oracles {
                what: OraclesTask::Pin
            })
        );
        assert_eq!(
            task_named(&["build", "oracles", "--lock", "l", "--into", "o"]),
            workspace(WorkspaceTask::Oracles {
                what: OraclesTask::Lay {
                    lock: path("l"),
                    into: path("o"),
                },
            })
        );
    }

    /// Verifies: M3.221, CLI-001. Technique: one case per command of the
    /// protocols', the corpus's, the catalogue's and the generators' share of
    /// `cargo xtask`'s tree, each flag it reads given. Oracle: the task each
    /// command names, with what it was given.
    #[test]
    fn the_protocol_s_corpus_s_compliance_s_and_generators_commands_are_read_as_their_tasks() {
        let workspace = |task| Some(super::Task::Workspace(task));
        let path = |path: &str| Some(PathBuf::from(path));
        assert_eq!(
            task_named(&["protocol", "update"]),
            workspace(WorkspaceTask::Wayland {
                what: WaylandTask::Update
            })
        );
        assert_eq!(
            task_named(&["corpus", "update", "--output", "c.tsv"]),
            workspace(WorkspaceTask::PdfLab {
                what: super::PdfLabTask::Survey {
                    into: path("c.tsv")
                },
            })
        );
        assert_eq!(
            task_named(&[
                "setup", "corpora", "--into", "s", "--tier", "release", "--within", "60",
                "--taken", "a.zip",
            ]),
            workspace(WorkspaceTask::Corpora {
                what: super::CorporaTask::Lay {
                    into: path("s"),
                    tier: Some(Tier::Release),
                    within: Some(60),
                    taken: path("a.zip"),
                },
            })
        );
        assert_eq!(
            task_named(&["build", "corpus", "--into", "f"]),
            workspace(WorkspaceTask::PdfLab {
                what: super::PdfLabTask::Fill { into: path("f") },
            })
        );
        assert_eq!(
            task_named(&["build", "seeds", "--store", "t"]),
            workspace(WorkspaceTask::PdfLab {
                what: super::PdfLabTask::Seeds { store: path("t") },
            })
        );
        assert_eq!(
            task_named(&["compliance", "update", "--commit", "c0ffee"]),
            workspace(WorkspaceTask::Compliance {
                what: ComplianceTask::Pin {
                    commit: "c0ffee".to_owned()
                },
            })
        );
        assert_eq!(
            task_named(&["validate", "compliance"]),
            workspace(WorkspaceTask::Compliance {
                what: ComplianceTask::Check
            })
        );
        for (verb, check) in [("build", false), ("verify", true)] {
            assert_eq!(
                task_named(&["__generate", verb, "--driver", "host-tools"]),
                workspace(WorkspaceTask::Generate {
                    check,
                    names: Vec::new(),
                    driver: vec!["host-tools".to_owned()],
                }),
                "{verb}"
            );
        }
    }

    /// Verifies: M3.221, CLI-001. Technique: one case per command of the
    /// sysroot's, its sandbox's and the ET Open rule set's share of `cargo
    /// xtask`'s tree, the sandbox's command given with words that look like
    /// options. Oracle: the task each command names, with what it was given
    /// (the sandbox's command word for word, as the sysroot's build hands it).
    #[test]
    fn the_sysroot_s_sandbox_s_and_intrusion_rules_commands_are_read_as_their_tasks() {
        let workspace = |task| Some(super::Task::Workspace(task));
        assert_eq!(
            task_named(&["build", "sysroot"]),
            workspace(WorkspaceTask::Sysroot {
                what: super::SysrootTask::Lay
            })
        );
        assert_eq!(
            task_named(&["sysroot", "update"]),
            workspace(WorkspaceTask::Sysroot {
                what: super::SysrootTask::Pin
            })
        );
        assert_eq!(
            task_named(&["__sandbox", "/work", "make", "-j", "4", "--quiet"]),
            workspace(WorkspaceTask::Sandbox {
                work: PathBuf::from("/work"),
                command: ["make", "-j", "4", "--quiet"].map(str::to_owned).to_vec(),
            })
        );
        assert_eq!(
            task_named(&["intrusion-rules", "update"]),
            workspace(WorkspaceTask::IntrusionRules {
                what: IntrusionRulesTask::Refresh
            })
        );
        assert_eq!(
            task_named(&["icons", "update", "--release", "48.1", "--sha256", "ab"]),
            workspace(WorkspaceTask::Icons {
                what: IconsTask::Update {
                    version: "48.1".to_owned(),
                    sha256: "ab".to_owned(),
                }
            })
        );
        assert_eq!(
            task_named(&["build", "traffic", "--into", "/corpus"]),
            workspace(WorkspaceTask::IntrusionRules {
                what: IntrusionRulesTask::Traffic {
                    into: PathBuf::from("/corpus"),
                    seed: None,
                }
            })
        );
        assert_eq!(
            task_named(&["build", "traffic", "--into", "/corpus", "--seed", "7"]),
            workspace(WorkspaceTask::IntrusionRules {
                what: IntrusionRulesTask::Traffic {
                    into: PathBuf::from("/corpus"),
                    seed: Some("7".to_owned()),
                }
            })
        );
    }

    /// Verifies: M3.221. Technique: error guessing (a command of the
    /// driver's own, a value handed past the reader). Oracle: the driver's
    /// command names no task and the run says whose it is; a misreading is
    /// said as the program's fault; neither runs anything.
    #[test]
    fn the_driver_s_own_command_and_a_misreading_run_nothing_and_are_said() {
        // The driver's own command: no task here, and the run fails saying
        // whose it is.
        assert_eq!(task_named(&["stage", "list"]), None);
        let words = [
            std::ffi::OsString::from("stage"),
            std::ffi::OsString::from("list"),
        ];
        let Ok(atomos_arguments::Asked::Run(invocation)) = atomos_arguments::read(
            &super::PROGRAM,
            &words,
            &atomos_arguments::Environment::default(),
        ) else {
            panic!("stage list is not read as a run");
        };
        let (output, kept) = Output::kept(false);
        assert_eq!(
            super::ran(&invocation, &output),
            std::process::ExitCode::FAILURE
        );
        assert!(
            kept.status().contains(
                "is a command of the CI's driver, which atomos-manual-build does not run"
            ),
            "{}",
            kept.status()
        );
        // A value the reader refuses, handed past it: the misreading is
        // said as the program's fault, and nothing runs.
        let words = [
            std::ffi::OsString::from("build"),
            std::ffi::OsString::from("site"),
        ];
        let Ok(atomos_arguments::Asked::Run(mut invocation)) = atomos_arguments::read(
            &super::PROGRAM,
            &words,
            &atomos_arguments::Environment::default(),
        ) else {
            panic!("build site is not read as a run");
        };
        invocation.given.push(atomos_arguments::Given {
            flag: &super::declared::DATE,
            argument: Some(std::os::unix::ffi::OsStringExt::from_vec(vec![0xff])),
            source: atomos_arguments::Source::Name,
        });
        let (output, kept) = Output::kept(false);
        assert_eq!(
            super::ran(&invocation, &output),
            std::process::ExitCode::FAILURE
        );
        assert!(
            kept.status()
                .contains("--date is declared as one type and read as another"),
            "{}",
            kept.status()
        );
    }

    /// What a task fetches where it is to fetch nothing.
    fn nothing(url: &str, _: u64) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        Err(oracles::tests::refused(url))
    }

    /// `task` run as [`run`] runs it, on the archive `registry`'s modules
    /// describe, with nothing to fetch and the pinned PDF corpus.
    fn fetching_nothing(
        task: &WorkspaceTask,
        (source, target): (&Path, &Path),
        output: &Output,
        registry: &Registry,
    ) -> Result<(), Error> {
        run(
            task,
            (source, target),
            output,
            (
                registry,
                &nothing,
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
    }

    #[test]
    fn the_desktop_is_built_beside_the_release_s_programs_or_where_it_is_told() {
        use std::os::unix::fs::PermissionsExt as _;

        let target = desktop::tests::programs();
        let source = plain(Path::new(manual::SOURCE));
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let task = |into| WorkspaceTask::Desktop {
            what: super::DesktopTask::Build { into },
        };
        fetching_nothing(&task(None), (&source, target.path()), &output, &registry).expect("built");
        let compositor = target
            .path()
            .join("release/desktop/usr/lib/atomos/atomos-compositor");
        assert_eq!(
            std::fs::metadata(&compositor)
                .expect("there")
                .permissions()
                .mode()
                & 0o777,
            0o711,
            "the compositor is undumpable, laid executable and not readable by those who run \
             it (decision 0365)"
        );
        // Told where: a directory of other files outside the target
        // directory is refused.
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(elsewhere.path().join("kept"), "").expect("written");
        assert!(matches!(
            fetching_nothing(
                &task(Some(elsewhere.path().to_owned())),
                (&source, target.path()),
                &output,
                &registry,
            ),
            Err(Error::Desktop(desktop::Error::Destination { .. }))
        ));
        assert!(elsewhere.path().join("kept").is_file());
    }

    /// Verifies: REQ-IDS-11. Technique: scenario. Oracle: specification.
    /// `cargo xtask intrusion-rules update` writes the pinned set into the
    /// workspace the manual's source lies in.
    #[test]
    fn the_intrusion_rules_task_refreshes_the_pinned_set() {
        let workspace = intrusion_rules::tests::workspace();
        let archive = intrusion_rules::tests::archive();
        let digest = atomos_hexadecimal::encode(
            atomos_cryptography::digest::Checksum::Md5
                .of(&archive)
                .expect("an MD5"),
        );
        let target = tempfile::tempdir().expect("a directory of the test's own");
        run(
            &WorkspaceTask::IntrusionRules {
                what: IntrusionRulesTask::Refresh,
            },
            (&workspace.path().join("manual"), target.path()),
            &Output::new(false),
            (
                &oracles::tests::registry(false),
                &intrusion_rules::tests::serving(archive, digest),
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
        .expect("refreshed");
        let pin = workspace
            .path()
            .join(intrusion_rules::FIXTURES)
            .join("pin.tsv");
        assert!(pin.is_file(), "{}", pin.display());
    }

    #[test]
    fn the_icon_theme_is_taken_into_the_workspace_above_the_manual() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let source = workspace.path().join("manual");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let task = WorkspaceTask::Icons {
            what: IconsTask::Update {
                version: "48.1".to_owned(),
                sha256: "0".repeat(64),
            },
        };
        let refused = fetching_nothing(
            &task,
            (source.as_path(), target.path()),
            &Output::new(false),
            &oracles::tests::registry(false),
        )
        .expect_err("nothing is served");
        assert!(
            matches!(
                &refused,
                Error::Icons(icons::Error::Unfetched { url, .. })
                    if url == "https://download.gnome.org/sources/adwaita-icon-theme/48/adwaita-icon-theme-48.1.tar.xz"
            ),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_path_is_said_without_its_climbs() {
        assert_eq!(
            plain(Path::new("/w/crates/atomos-manual-build/../../manual")),
            PathBuf::from("/w/manual")
        );
        assert_eq!(plain(Path::new("../x")), PathBuf::from("../x"));
    }

    #[test]
    fn every_task_runs_on_the_manual_and_puts_its_output_where_it_is_told() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let source = plain(Path::new(manual::SOURCE));
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let task = |what| WorkspaceTask::Manual { what };
        manual::rendered_for(&source, &target.path().join("manual/diagrams"));
        fetching_nothing(
            &task(ManualTask::Build { into: None }),
            (&source, target.path()),
            &output,
            &registry,
        )
        .expect("built");
        assert!(target.path().join("manual/html/index.html").is_file());
        // The pages built followed, as a copy of them elsewhere is; and a
        // copy with a page taken away is refused, naming what it lost.
        fetching_nothing(
            &task(ManualTask::Links {
                directory: target.path().join("manual/html"),
            }),
            (&source, target.path()),
            &output,
            &registry,
        )
        .expect("followed");
        std::fs::remove_file(target.path().join("manual/html/desktop/calculator.html"))
            .expect("a page taken away");
        let broken = fetching_nothing(
            &task(ManualTask::Links {
                directory: target.path().join("manual/html"),
            }),
            (&source, target.path()),
            &output,
            &registry,
        )
        .expect_err("a page is missing");
        assert!(
            atomos_error::said(&broken).contains("desktop/calculator.html"),
            "{}",
            atomos_error::said(&broken)
        );
        fetching_nothing(
            &task(ManualTask::Check),
            (&source, target.path()),
            &output,
            &registry,
        )
        .expect("checked");

        // The pictures' words pinned to the pixels they were read against;
        // a picture that cannot be read pins nothing.
        let pictured = manual::pictured(manual::LISTED);
        let pin = || {
            run(
                &task(ManualTask::Pin),
                (&pictured.path().join("manual"), target.path()),
                &output,
                (
                    &registry,
                    &nothing,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[],
                ),
            )
        };
        pin().expect("pinned");
        let lock =
            std::fs::read_to_string(pictured.path().join("manual/pictures.lock")).expect("written");
        assert_eq!(
            lock.lines()
                .filter(|line| !line.starts_with('#'))
                .map(|line| line.split_once(' ').map(|(id, _)| id))
                .collect::<Vec<_>>(),
            [Some("app-main"), Some("desktop")]
        );
        std::fs::remove_file(
            pictured
                .path()
                .join("crates/app/tests/golden/main/window.png"),
        )
        .expect("taken away");
        assert!(matches!(
            pin(),
            Err(Error::Manual(manual::Error::Faults(_)))
        ));
        assert_eq!(
            std::fs::read_to_string(pictured.path().join("manual/pictures.lock")).expect("kept"),
            lock,
            "nothing pinned"
        );
    }

    /// What a page says of atomos to a search engine, a preview card and the
    /// structured data: what builds immutable Linux systems, never "Debian
    /// systems" -- Debian is its base, not what it is.
    fn told_what_it_is(page: &str) {
        let told: Vec<&str> = page
            .lines()
            .filter(|line| {
                ["<title>", "<meta ", "<script type=\"application/ld+json\">"]
                    .iter()
                    .any(|tag| line.trim_start().starts_with(tag))
            })
            .collect();
        assert!(told.len() > 10, "{told:?}");
        for line in told {
            assert!(
                !line.to_ascii_lowercase().contains("debian system"),
                "{line}"
            );
        }
    }

    #[test]
    fn the_website_is_built_with_the_manual_beneath_it_and_a_release_to_download() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let source = plain(Path::new(manual::SOURCE));
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        manual::rendered_for(&source, &target.path().join("manual/diagrams"));
        // A release is published: built for its address, dated, with its
        // Impressum. Every build is a draft, so that a figure the site
        // waits for does not stop this test of the task.
        let impressum = target.path().join("impressum.txt");
        std::fs::write(&impressum, "A publisher\nA street 1\n\nA line").expect("written");
        let site = |into: Option<PathBuf>, release: Option<PathBuf>| {
            let published = release.is_some();
            fetching_nothing(
                &WorkspaceTask::Site {
                    what: SiteTask::Build {
                        into,
                        manual: None,
                        release,
                        url: published.then(|| "https://example.org/".to_owned()),
                        date: published.then(|| "2026-12-21".to_owned()),
                        impressum: published.then(|| impressum.clone()),
                        draft: true,
                    },
                },
                (&source, target.path()),
                &output,
                &registry,
            )
        };
        // The manual is built first, where the site takes it from.
        let unbuilt = atomos_error::said(&site(None, None).expect_err("no manual built"));
        assert!(
            unbuilt.contains("it is no manual `cargo xtask build manual` built"),
            "{unbuilt}"
        );
        fetching_nothing(
            &WorkspaceTask::Manual {
                what: ManualTask::Build { into: None },
            },
            (&source, target.path()),
            &output,
            &registry,
        )
        .expect("the manual built");
        let release = site::tests::released();
        site(None, Some(release.path().to_owned())).expect("built");
        let built = target.path().join("site").join(site::PUBLIC);
        let start = std::fs::read_to_string(built.join("index.html")).expect("the start page");
        assert!(start.contains("<h1 id=\"hero-title\""), "{start}");
        assert!(
            start.contains("atomos 0.1.0-nightly.1"),
            "the release's version: {start}"
        );
        let download = std::fs::read_to_string(built.join("download/index.html")).expect("a page");
        assert!(download.contains("0.1.0-nightly.1"), "{download}");
        told_what_it_is(&start);
        told_what_it_is(&download);
        // Titled with the site's claim, the start page's heading.
        assert!(
            start.contains(
                "<title>atomos builds every machine you run as a signed, tested, immutable Linux \
                 system</title>"
            ),
            "{start}"
        );
        assert!(
            download.contains("releases/0.1.0-nightly.1/atomos-0.1.0-nightly.1.provenance.json"),
            "{download}"
        );
        assert!(built.join("manual/index.html").is_file());
        assert!(!built.join("manual").join(manual::BUILT).exists());
        assert!(built.join("releases/0.1.0-nightly.1/SHA256SUMS").is_file());
        // The pages built followed, as the manual's are: no link of the site
        // leads nowhere, and nothing is loaded from another site.
        fetching_nothing(
            &WorkspaceTask::Manual {
                what: ManualTask::Links {
                    directory: built.clone(),
                },
            },
            (&source, target.path()),
            &output,
            &registry,
        )
        .expect("followed");
        // Without a release, where it is told: the download page says that
        // none is published yet and how one comes to be there, names the
        // files every release holds, and offers nothing to download but the
        // key.
        let elsewhere = target.path().join("elsewhere");
        site(Some(elsewhere.clone()), None).expect("built");
        let download =
            std::fs::read_to_string(elsewhere.join("public/download/index.html")).expect("a page");
        assert!(
            download.contains("<code>atomos-&lt;version&gt;.provenance.json</code>"),
            "{download}"
        );
        assert!(
            download.contains("No release is published yet. What exists today is the release key"),
            "{download}"
        );
        assert!(!download.contains("Download the package"), "{download}");
        // A site built into the manual it is built with would empty it.
        let into = atomos_error::said(
            &site(Some(target.path().join("manual")), None).expect_err("refused"),
        );
        assert!(
            into.contains("it holds the manual the site is built with"),
            "{into}"
        );
    }

    #[test]
    fn the_decisions_the_sites_claims_rest_on_are_pinned_in_its_sources() {
        let workspace = site::tests::workspace();
        let target = tempfile::tempdir().expect("a directory of the test's own");
        run(
            &WorkspaceTask::Site {
                what: SiteTask::Pin,
            },
            (&workspace.path().join("manual"), target.path()),
            &Output::new(false),
            (
                &oracles::tests::registry(false),
                &nothing,
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
        .expect("pinned");
        let lock =
            std::fs::read_to_string(workspace.path().join("site/claims.lock")).expect("written");
        assert!(lock.ends_with(&format!(
            "\n0001-a {}\n",
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(b"a decision"))
        )));
    }

    #[test]
    fn the_oracles_are_pinned_in_the_workspace_and_laid_out_where_told_or_in_the_target() {
        // The workspace above the manual's directory, as `manual/` is in
        // the repository.
        let workspace = oracles::tests::workspace("greeting\n");
        let source = workspace.path().join("manual");
        let target = oracles::tests::directory();
        let output = Output::new(false);
        let task = |what| WorkspaceTask::Oracles { what };
        let places = (source.as_path(), target.path());
        let installing = oracles::tests::registry(true);
        let archive = oracles::tests::archive;
        run(
            &task(OraclesTask::Pin),
            places,
            &output,
            (
                &installing,
                &archive,
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
        .expect("pinned");
        let lock = workspace.path().join(oracles::LOCK);
        assert!(
            std::fs::read_to_string(&lock)
                .expect("written")
                .contains("\npackage greeting "),
            "pinned into the workspace's lock list"
        );
        // Unanswered: said as the archive's.
        assert!(matches!(
            run(
                &task(OraclesTask::Pin),
                places,
                &output,
                (
                    &installing,
                    &nothing,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[]
                )
            ),
            Err(Error::Oracles(oracles::Error::Unasked(_)))
        ));

        // By default, the workspace's list into the target directory.
        let lay = |lock, into| WorkspaceTask::Oracles {
            what: OraclesTask::Lay { lock, into },
        };
        run(
            &lay(None, None),
            places,
            &output,
            (
                &installing,
                &archive,
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
        .expect("laid out");
        let laid: Vec<_> = std::fs::read_dir(target.path().join(oracles::LAID))
            .expect("laid out in the target directory")
            .collect();
        assert_eq!(laid.len(), 1);
        // Told where: the list named, into the directory named.
        let elsewhere = workspace.path().join("elsewhere.lock");
        moved(
            Name::path(&lock),
            Name::path(&elsewhere),
            Existing::Replaced,
        )
        .expect("moved");
        let into = workspace.path().join("laid");
        run(
            &lay(Some(elsewhere), Some(into.clone())),
            places,
            &output,
            (
                &installing,
                &archive,
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
        .expect("laid out");
        assert_eq!(std::fs::read_dir(&into).expect("laid out there").count(), 1);
        assert!(matches!(
            run(
                &lay(None, None),
                places,
                &output,
                (
                    &installing,
                    &archive,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[]
                )
            ),
            Err(Error::Oracles(oracles::Error::File { .. }))
        ));
    }

    #[test]
    fn the_wayland_code_is_updated_in_the_workspace_above_the_manual() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let source = workspace.path().join("manual");
        let root = workspace.path().join(wayland::CRATE);
        wayland::tests::protocols_crate(&root, "9.0.0");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let places = (source.as_path(), target.path());
        let task = |what| WorkspaceTask::Wayland { what };
        let download = wayland::tests::serving(wayland::tests::LISTING);
        for _ in 0..2 {
            // Once to the newest release, and once finding it pinned.
            run(
                &task(WaylandTask::Update),
                places,
                &output,
                (
                    &registry,
                    &download,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[],
                ),
            )
            .expect("updated");
        }
        assert!(
            std::fs::read_to_string(root.join("protocols/pins.yaml"))
                .expect("written")
                .contains("version: 9.1.0\n")
        );
        assert!(
            root.join(atomos_wayland_scanner::pins::GENERATED)
                .join("mod.rs")
                .is_file()
        );
        // A protocol whose XML is not there yet is taken from the release
        // pinned, which stays.
        let xml = root.join("protocols/wayland.xml");
        std::fs::remove_file(&xml).expect("removed");
        run(
            &task(WaylandTask::Update),
            places,
            &output,
            (
                &registry,
                &download,
                &nothing,
                &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                &[],
            ),
        )
        .expect("taken");
        assert!(xml.is_file());
        std::fs::remove_file(root.join("protocols/pins.yaml")).expect("removed");
        assert!(matches!(
            run(
                &task(WaylandTask::Update),
                places,
                &output,
                (
                    &registry,
                    &download,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[]
                )
            ),
            Err(Error::Wayland(_))
        ));
    }

    /// Verifies: REQ-COMPLIANCE-10. Technique: scenario (the data set's
    /// rows held to a catalogue that lacks them; a catalogue they hold to,
    /// pinned; then checked against the crate's own pin). Oracle:
    /// specification -- the task holds the data set's rows to the release
    /// before it writes the pin in the workspace above the manual, and a
    /// check of a document that is not the pinned release fails.
    ///
    /// Class: P.
    #[test]
    fn the_catalogue_is_pinned_in_the_workspace_above_the_manual_and_checked_against_its_pin() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let file = workspace.path().join(crate::compliance::PIN_FILE);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        let source = workspace.path().join("manual");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let places = (source.as_path(), target.path());
        let commit = "91e640d02c7297417fa2bdee15b0b6084416e964".to_owned();
        let download = crate::compliance::tests::serving_catalogue();
        let pinning = ComplianceTask::Pin { commit };
        assert!(matches!(
            run(
                &WorkspaceTask::Compliance {
                    what: ComplianceTask::Pin {
                        commit: "91e640d02c7297417fa2bdee15b0b6084416e964".to_owned()
                    }
                },
                places,
                &output,
                (
                    &registry,
                    &download,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[]
                ),
            ),
            Err(Error::Compliance(crate::compliance::Error::Unheld { .. }))
        ));
        assert!(!file.exists());
        compliance_task(
            &pinning,
            &plain(&source.join("..")),
            &crate::compliance::tests::ROWS,
            &output,
            &download,
        )
        .expect("pinned");
        assert!(file.is_file());
        assert!(matches!(
            run(
                &WorkspaceTask::Compliance {
                    what: ComplianceTask::Check
                },
                places,
                &output,
                (
                    &registry,
                    &download,
                    &nothing,
                    &crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority)),
                    &[]
                )
            ),
            Err(Error::Compliance(crate::compliance::Error::Refused { .. }))
        ));
    }

    #[test]
    fn the_generated_files_are_written_and_checked_in_the_workspace_above_the_manual() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        crate::generated::tests::workspace(workspace.path());
        let source = workspace.path().join("manual");
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let registry = oracles::tests::registry(false);
        let places = (source.as_path(), target.path());
        let generate = |check, driver: &[&str]| {
            fetching_nothing(
                &WorkspaceTask::Generate {
                    check,
                    names: Vec::new(),
                    driver: driver.iter().map(|name| (*name).to_owned()).collect(),
                },
                places,
                &output,
                &registry,
            )
        };
        // Without the driver's names, its row is of no generator.
        let alone = generate(true, &[]);
        assert!(
            matches!(
                &alone,
                Err(Error::Generated(crate::generated::Error::Registry(wrong)))
                    if wrong == &["docs/host-tools.md names `cargo xtask build generated host-tools`, \
                                   which is no generator"]
            ),
            "{alone:?}"
        );
        let generate = |check| generate(check, &["host-tools"]);
        let checked = generate(true);
        assert!(
            matches!(
                checked,
                Err(Error::Generated(crate::generated::Error::Differs(_)))
            ),
            "{checked:?}"
        );
        generate(false).expect("written");
        generate(false).expect("nothing left to write");
        generate(true).expect("as generated");
        assert!(workspace.path().join("docs/requirements.md").is_file());
    }

    /// A program as cargo leaves it at `path`: the program and cargo's lock
    /// beside it, and no `CACHEDIR.TAG` anywhere.
    fn built(path: &Path) {
        std::fs::create_dir_all(path.parent().expect("its directory")).expect("made");
        std::fs::write(path, "a program").expect("written");
        std::fs::write(path.with_file_name(LOCK), "").expect("written");
    }

    #[test]
    fn the_target_directory_is_the_one_cargo_laid_the_program_out_in_without_a_tag() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("elsewhere/target");
        let program = target.join("debug/atomos-manual-build");
        built(&program);
        assert_eq!(target_of(&program, None).expect("found"), target);
        // Built with `--target`: within the target directory, never above it.
        let crossed = target.join("x86_64-unknown-linux-gnu/release/atomos-manual-build");
        built(&crossed);
        assert_eq!(
            target_of(&crossed, None).expect("found"),
            target.join("x86_64-unknown-linux-gnu")
        );
    }

    #[test]
    fn the_target_directory_cargo_target_dir_names_is_taken_with_the_program_in_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("target");
        let crossed = target.join("x86_64-unknown-linux-gnu/debug/atomos-manual-build");
        built(&crossed);
        let real = target.canonicalize().expect("real");
        assert_eq!(target_of(&crossed, Some(&target)).expect("found"), real);
        // Named through a link, it is the directory the link leads to.
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("linked");
        assert_eq!(target_of(&crossed, Some(&link)).expect("found"), real);

        // Another directory, and one that is not there: the program is in
        // neither, whatever is above it.
        let other = directory.path().join("other");
        std::fs::create_dir(&other).expect("made");
        for stated in [other, directory.path().join("gone")] {
            let Err(manual::Error::Target { why, .. }) = target_of(&crossed, Some(&stated)) else {
                panic!("{stated:?}: refused");
            };
            assert_eq!(
                why,
                format!(
                    "it is not in {}, the target directory CARGO_TARGET_DIR names",
                    stated.display()
                )
            );
        }
    }

    #[test]
    fn a_program_cargo_did_not_leave_where_it_is_has_no_target_directory() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // A copy of the program, without the lock cargo keeps beside it: a
        // target directory found above it could be anything.
        let copied = directory.path().join("usr/local/bin/atomos-manual-build");
        std::fs::create_dir_all(copied.parent().expect("its directory")).expect("made");
        std::fs::write(&copied, "a program").expect("written");
        let refused = target_of(&copied, Some(directory.path())).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "{} is in no target directory cargo built it into: no .cargo-lock is beside it, \
                 as cargo keeps in every directory it builds programs into; run the tasks as \
                 `cargo xtask`",
                copied.display()
            )
        );
        // Nor a program with no directory above its own.
        assert!(target_of(Path::new("atomos-manual-build"), None).is_err());
    }

    #[test]
    fn an_error_is_said_with_every_cause_under_it() {
        let error = manual::Error::File {
            doing: "reading",
            path: "manual/book.toml".into(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert_eq!(atomos_error::said(&error), "reading manual/book.toml: gone");
    }

    /// Verifies: REQ-PDF-49. Technique: scenario.
    /// Oracle: the program's dispatch -- `pdf-lab` is the lab's task, on
    /// the lab it is handed, its error the program's.
    #[test]
    fn the_pdf_corpus_s_tasks_run_on_the_lab_they_are_handed() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let mut labs = crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority));
        labs.pdf.tables.corpus = "not a table".to_owned();
        let refused = run(
            &super::WorkspaceTask::PdfLab {
                what: super::PdfLabTask::Fill { into: None },
            },
            (&plain(Path::new(manual::SOURCE)), target.path()),
            &Output::new(false),
            (
                &oracles::tests::registry(false),
                &nothing,
                &nothing,
                &labs,
                &[],
            ),
        )
        .expect_err("a corpus table that does not read");
        assert!(
            matches!(
                refused,
                super::Error::PdfLab(crate::pdf_lab::Error::Manifest(_))
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_pinning_reads_the_workspace_above_the_manual_and_says_its_refusal_whole() {
        // Requirement: `sysroot update` pins the workspace's own components
        // (zfssysroot, item 1). Technique: a workspace of the test's own
        // whose lock list does not read, so that nothing is built. Oracle:
        // the sysroot's error, boxed into the program's, naming the list.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(directory.path().join("manual")).expect("made");
        std::fs::create_dir_all(directory.path().join("ci")).expect("made");
        std::fs::write(directory.path().join(sysroot::LOCK), "nonsense\n").expect("written");
        let registry = oracles::tests::registry(false);
        let refused = fetching_nothing(
            &WorkspaceTask::Sysroot {
                what: super::SysrootTask::Pin,
            },
            (&directory.path().join("manual"), directory.path()),
            &Output::new(false),
            &registry,
        )
        .expect_err("refused");
        assert!(
            matches!(&refused, Error::Sysroot(error) if matches!(**error, sysroot::Error::Lock(_))),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with("ci/sysroot.lock: "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-FORMAT-264. Technique: scenario. Oracle: specification.
    /// The program's dispatch: `picture-lab` is the picture lab's task, on
    /// the lab it is handed, its error the program's.
    #[test]
    fn the_picture_corpus_s_tasks_run_on_the_lab_they_are_handed() {
        let target = tempfile::tempdir().expect("a directory of the test's own");
        let mut labs = crate::Labs::pinned(Checked::Not(Unchecked::TestAuthority));
        labs.picture.tables.corpus = "not a table".to_owned();
        let refused = run(
            &super::WorkspaceTask::PictureLab {
                what: super::PictureLabTask::Fill { into: None },
            },
            (&plain(Path::new(manual::SOURCE)), target.path()),
            &Output::new(false),
            (
                &oracles::tests::registry(false),
                &nothing,
                &nothing,
                &labs,
                &[],
            ),
        )
        .expect_err("a corpus table that does not read");
        assert!(
            matches!(
                refused,
                super::Error::PictureLab(crate::picture_lab::Error::Manifest(_))
            ),
            "{refused:?}"
        );
    }
}
