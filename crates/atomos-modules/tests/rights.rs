// SPDX-License-Identifier: Apache-2.0

//! What every program may do, as the manual shows it (decision 0411 item
//! 5, "In the manual", and its rule 3): each program's listing, which the
//! unit writer lays beside its unit in the image
//! (`atomos_program_manifest::rights`), held equal to its page under
//! `docs/rights/`, and linked from the page of the module that lays it --
//! and, for a program a page of the manual's Desktop is about
//! (`atomos-<page>`, `atomos-<page>-<part>`, or one whose unit the page
//! names), from that page too. What each listing says of the walls is held
//! to the unit laid beside it: what it may never do, and the address
//! families it may open a socket in.
//!
//! The listings are the ones the example machines' builds lay -- every
//! machine of every example project, built in process as a build builds it
//! on the stand-in for what Debian lays -- each program's from the first
//! machine that lays it, projects and machines in their order; and then
//! each one a module's golden case lays that no example machine does --
//! a golden holds its module's files alone, a listing among them, read as
//! an input -- modules and cases in their order. The index,
//! `docs/rights/README.md`, names each with its module and where it is
//! taken from.
//! A listing changed is a reviewed diff: `ATOMOS_BLESS=1 cargo test -p
//! atomos-modules --test rights` writes the pages again.
//!
//! Technique: an equality of two enumerations -- the listings the builds
//! lay, and the pages beside the index -- each page to its listing's
//! bytes, and an inclusion: every module page links each listing of its
//! module's. Oracle: the image the builds wrote.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_modulekit::rootfs::Content;
use atomos_programs::RIGHTS_LISTINGS;
use atomos_testkit::golden;

/// The pages of the listings, beside their index.
const PAGES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rights");

/// The index of the listings' pages.
const INDEX: &str = "README.md";

/// The modules' pages, each of which links its module's listings.
const MODULE_PAGES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/modules");

/// The modules' golden cases, a directory a module: what a module lays
/// where no example machine asks it.
const GOLDENS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");

/// The manual's pages of the atomos Desktop, each of which links the
/// listings of the parts it is about.
const DESKTOP_PAGES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual/src/desktop");

/// One listing, as a build laid it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Laid {
    /// The module whose step laid it.
    module: String,
    /// Where it is taken from: the example machine whose build laid it
    /// first, `examples/<project>/<file>` -- the repository's path, which
    /// the docs' rules read as one -- or the module's golden case,
    /// `tests/golden/<module>/<case>.txt`.
    from: String,
    /// What it says.
    text: String,
    /// The unit laid beside it by the same build or golden case,
    /// `<name>.service` or a template's `<name>@.service`, if one is.
    unit: Option<String>,
}

/// Where the unit writer lays a unit.
const UNITS: &str = "/etc/systemd/system";

/// The unit of the program `name`, as `read` gives a file by its path: its
/// own, or its template's.
fn unit_beside(name: &str, read: impl Fn(&str) -> Option<String>) -> Option<String> {
    read(&format!("{UNITS}/{name}.service")).or_else(|| read(&format!("{UNITS}/{name}@.service")))
}

/// Every listing the example machines' builds lay, by its program's name:
/// each from the first machine that lays it; and each one only a module's
/// golden case lays ([`listings_of_the_goldens`]).
fn listings_laid() -> BTreeMap<String, Laid> {
    let directory = format!("{}/", RIGHTS_LISTINGS.trim_start_matches('/'));
    let mut laid = BTreeMap::new();
    for machine in common::every_example_machine() {
        let built = common::built_example(&machine);
        for (path, entry) in built.image.entries() {
            let Some(file) = path.strip_prefix(&directory) else {
                continue;
            };
            let Content::File(bytes) = &entry.content else {
                continue;
            };
            let name = file.strip_suffix(".md").unwrap_or(file).to_owned();
            if laid.contains_key(&name) {
                continue;
            }
            let module = built
                .writers_of(path)
                .first()
                .map_or_else(String::new, |module| (*module).to_owned());
            let unit = unit_beside(&name, |unit| {
                built
                    .image
                    .read(unit)
                    .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            });
            laid.insert(
                name,
                Laid {
                    module,
                    from: format!("examples/{machine}"),
                    text: String::from_utf8(bytes.clone()).expect("a listing is text"),
                    unit,
                },
            );
        }
    }
    listings_of_the_goldens(&mut laid, Path::new(GOLDENS));
    laid
}

/// Into `laid`, each listing a module's golden case under `goldens` holds
/// that `laid` does not: by the module whose golden it is, from the first
/// case that holds it, modules and cases in their order, with the unit the
/// case lays beside it. A golden says each file its module wrote as a line
/// `== /<path>  file, ...` and then its text, up to the next such line.
fn listings_of_the_goldens(laid: &mut BTreeMap<String, Laid>, goldens: &Path) {
    let directory = format!("{RIGHTS_LISTINGS}/");
    for module in sorted(goldens) {
        let Some(name) = module.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let name = name.to_owned();
        for case in sorted(&module) {
            if case.extension().is_none_or(|extension| extension != "txt") {
                continue;
            }
            let files = files_of(&std::fs::read_to_string(&case).expect("a golden case"));
            let file = case
                .file_name()
                .map_or_else(String::new, |file| file.to_string_lossy().into_owned());
            for (path, text) in &files {
                let Some(program) = path
                    .strip_prefix(&directory)
                    .and_then(|rest| rest.strip_suffix(".md"))
                else {
                    continue;
                };
                laid.entry(program.to_owned()).or_insert_with(|| Laid {
                    module: name.clone(),
                    from: format!("tests/golden/{name}/{file}"),
                    text: text.clone(),
                    unit: unit_beside(program, |unit| files.get(unit).cloned()),
                });
            }
        }
    }
}

/// The files a golden case says, by their paths: each a line
/// `== /<path>  file, ...` and then its text, up to the next line that
/// begins `== /`.
fn files_of(golden: &str) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let mut lines = golden.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(path) = line
            .strip_prefix("== ")
            .and_then(|rest| rest.split_once("  file,"))
            .map(|(path, _)| path.to_owned())
        else {
            continue;
        };
        let mut text = String::new();
        while let Some(said) = lines.next_if(|next| !next.starts_with("== /")) {
            text.push_str(said);
            text.push('\n');
        }
        files.insert(path, text);
    }
    files
}

/// What a listing says it may never do for the line `line` of its unit,
/// the start of each entry -- `- <what>: ` -- where the line keeps the
/// program from something (`atomos_program_manifest::rights`, "What it may
/// never do"): the oracle, each directive and value as systemd.exec(5) and
/// systemd.resource-control(5) say what it keeps a service from. A line
/// `InaccessiblePaths=` keeps it from each path it names, one entry each,
/// `- reach <path>: `, systemd's `-` before a path left out.
fn never_entries_of(line: &str) -> Vec<String> {
    let Some((directive, value)) = line.split_once('=') else {
        return Vec::new();
    };
    let what = match (directive, value) {
        ("NoNewPrivileges", "yes") => "gain a privilege its parent did not have",
        ("ProtectSystem", "strict") => "write anywhere but where it is granted above",
        ("ProtectHome", "yes") => "see the persons' homes",
        ("ProtectHome", "read-only") => "write in the persons' homes",
        ("ProtectHome", "tmpfs") => "see another home than its own",
        ("PrivateTmp", _) => "share its temporary files with another program",
        ("ProtectProc", _) => "see the processes of another account",
        ("ProtectKernelTunables", "yes") => "change the kernel's settings",
        ("ProtectKernelModules", "yes") => "load a kernel module",
        ("ProtectKernelLogs", "yes") => "read the kernel's log",
        ("ProtectControlGroups", "yes") => "change how the machine's work is bounded",
        ("ProtectClock", "yes") => "set the clock, or read its discipline",
        ("ProtectHostname", "yes") => "change the machine's name",
        ("RestrictSUIDSGID", "yes") => "make a file that runs with its owner's rights",
        ("RestrictRealtime", "yes") => "take realtime scheduling",
        ("RestrictNamespaces", "yes") => "make a namespace",
        ("RestrictNamespaces", namespaces) => {
            return vec![format!("- make a namespace but of {namespaces}: ")];
        }
        ("LockPersonality", "yes") => "change how the kernel runs its programs",
        ("SystemCallArchitectures", "native") => "make the system calls of another architecture",
        ("MemoryDenyWriteExecute", "yes") => "map memory both writable and executable",
        ("DevicePolicy", "closed") => "reach a device it is not granted",
        ("SystemCallFilter", refused) => {
            return refused
                .strip_prefix('~')
                .map(|group| format!("- make the calls of {group}: "))
                .into_iter()
                .collect();
        }
        ("InaccessiblePaths", hidden) => {
            return hidden
                .split_whitespace()
                .map(|path| format!("- reach {}: ", path.trim_start_matches('-')))
                .collect();
        }
        ("CapabilityBoundingSet", "") => "hold a capability",
        ("RestrictAddressFamilies", "none") => "open a socket",
        ("IPAddressDeny", "any") => "send to or receive from an address it is not granted above",
        _ => return Vec::new(),
    };
    vec![format!("- {what}: ")]
}

/// What the listing of `name` says of its walls otherwise than `unit`, the
/// unit laid beside it: each entry a line of the unit keeps it from
/// ([`never_entries_of`]) that its listing's part "What it may never do"
/// does not say, each entry there no line of the unit says -- a path hidden
/// from it among them, which its unit's `InaccessiblePaths=` names -- and
/// the address families, which the listing says as the unit's
/// `RestrictAddressFamilies=` names them -- every family where the unit
/// names none.
fn walls_otherwise(name: &str, listing: &str, unit: &str) -> Vec<String> {
    let says = |text: &str, line: &str| text.lines().any(|said| said.starts_with(line));
    let never: Vec<&str> = listing
        .split_once("\n## What it may never do\n")
        .map_or("", |(_, rest)| rest.split("\n## ").next().unwrap_or(rest))
        .lines()
        .filter(|line| line.starts_with("- "))
        .collect();
    let keeping: Vec<(&str, String)> = unit
        .lines()
        .flat_map(|line| {
            never_entries_of(line)
                .into_iter()
                .map(move |entry| (line, entry))
        })
        .collect();
    let mut wrong: Vec<String> = keeping
        .iter()
        .filter(|(_, entry)| !never.iter().any(|said| said.starts_with(entry.as_str())))
        .map(|(line, entry)| {
            format!("{name}: its unit says {line:?}, and its listing does not say {entry:?}")
        })
        .collect();
    wrong.extend(
        never
            .iter()
            .filter(|said| {
                !keeping
                    .iter()
                    .any(|(_, entry)| said.starts_with(entry.as_str()))
            })
            .map(|said| {
                format!("{name}: its listing says {said:?}, which no line of its unit says")
            }),
    );
    let families = match unit
        .lines()
        .find_map(|line| line.strip_prefix("RestrictAddressFamilies="))
    {
        None => "- sockets of every address family: ".to_owned(),
        Some("none") => "- no socket at all: ".to_owned(),
        Some(families) => format!(
            "- sockets of {}: ",
            families.split_whitespace().collect::<Vec<_>>().join(", ")
        ),
    };
    if !says(listing, &families) {
        wrong.push(format!(
            "{name}: its unit's address families are said {families:?} nowhere in its listing"
        ));
    }
    wrong
}

/// What every listing of `laid` says of its walls otherwise than the unit
/// beside it ([`walls_otherwise`]), and each laid with no unit beside it.
fn walls_unheld(laid: &BTreeMap<String, Laid>) -> Vec<String> {
    laid.iter()
        .flat_map(|(name, listing)| match &listing.unit {
            Some(unit) => walls_otherwise(name, &listing.text, unit),
            None => vec![format!(
                "{name}: {} lays its listing and no unit {UNITS}/{name}.service beside it",
                listing.from
            )],
        })
        .collect()
}

/// The entries of `directory`, in their order; none where it cannot be
/// read.
fn sorted(directory: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory).map_or_default(|entries| {
        entries
            .map(|entry| entry.expect("an entry").path())
            .collect()
    });
    entries.sort();
    entries
}

/// The index of `laid`: each program's page, with the module that lays it
/// and where it is taken from.
fn listings_index(laid: &BTreeMap<String, Laid>) -> String {
    let mut index = String::from(
        "# What every program may do\n\n\
         Generated from each program's manifest, as its unit is (decision 0411): the listing the \
         build lays beside the program's unit, at `/usr/share/doc/atomos/rights/<program>.md`. \
         Each page here is the listing as the first example machine that runs the program lays \
         it, or, where no example machine runs it, as the first of its module's golden cases \
         lays it; a machine's own build lays its own, from its configuration. Never written by \
         hand: `ATOMOS_BLESS=1 cargo test -p atomos-modules --test rights` writes the pages \
         again.\n\n\
         No program tells a person of a refusal yet. When atomos refuses a program something, \
         nothing on the machine shows it to the person, and nothing names the listing: these \
         pages, and the listing beside each unit, are what there is to read.\n\n\
         | Program | Module | As laid by |\n\
         | --- | --- | --- |\n",
    );
    for (name, listing) in laid {
        let _ = writeln!(
            index,
            "| [`{name}`]({name}.md) | [`{module}`](../modules/{module}.md) | `{from}` |",
            module = listing.module,
            from = listing.from,
        );
    }
    index
}

/// The pages of `directory` but its index, by name without `.md`.
fn pages_in(directory: &Path) -> Vec<String> {
    let mut pages: Vec<String> = std::fs::read_dir(directory).map_or_default(|entries| {
        entries
            .map(|entry| entry.expect("a page").file_name())
            .filter_map(|name| name.into_string().ok())
            .filter(|name| name != INDEX)
            .filter_map(|name| name.strip_suffix(".md").map(str::to_owned))
            .collect()
    });
    pages.sort_unstable();
    pages
}

/// What is wrong of `pages` against `laid`: each page no build lays, by
/// its name.
fn unlaid(laid: &BTreeMap<String, Laid>, pages: &[String]) -> Vec<String> {
    pages
        .iter()
        .filter(|page| !laid.contains_key(*page))
        .map(|page| {
            format!(
                "docs/rights/{page}.md is the listing of no program an example machine or a \
                 golden case lays: take it away"
            )
        })
        .collect()
}

/// Each page under `directory` held to its listing in `laid` by the one
/// compare-or-bless (`atomos_testkit::golden::held`): a page that is not
/// its listing's bytes, or is not there, fails the run with what differs
/// -- and, blessing, is written anew: how many were.
fn hold_pages(laid: &BTreeMap<String, Laid>, directory: &Path) -> usize {
    laid.iter()
        .filter(|(name, listing)| {
            golden::held(directory.join(format!("{name}.md")), &listing.text).written
        })
        .count()
}

/// How holding the pages ended: so many written anew, or a panic saying
/// what.
enum Held {
    /// The pages written anew, blessing; none, comparing.
    Written(usize),
    /// What the run's panic said.
    Refused(String),
}

/// How [`hold_pages`] ended over `laid` and `directory`.
fn held_ending(laid: &BTreeMap<String, Laid>, directory: &Path) -> Held {
    std::panic::catch_unwind(|| hold_pages(laid, directory)).map_or_else(
        |payload| {
            Held::Refused(
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| {
                        payload
                            .downcast_ref::<&str>()
                            .map(|text| (*text).to_owned())
                    })
                    .unwrap_or_default(),
            )
        },
        Held::Written,
    )
}

/// The link from a module's page to the listing of `program`.
fn link(program: &str) -> String {
    format!("](../rights/{program}.md)")
}

/// What is wrong of the module pages `read` gives, by the module's name,
/// against `laid`: each listing of a module's its page does not link, and
/// each module with listings and no page.
fn unlinked(laid: &BTreeMap<String, Laid>, read: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut by_module: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, listing) in laid {
        by_module
            .entry(listing.module.as_str())
            .or_default()
            .push(name.as_str());
    }
    let mut wrong = Vec::new();
    for (module, programs) in by_module {
        let Some(page) = read(module) else {
            wrong.push(format!(
                "the module {module} lays {}, and has no page docs/modules/{module}.md to link \
                 them from",
                programs.join(", ")
            ));
            continue;
        };
        wrong.extend(
            programs
                .into_iter()
                .filter(|program| !page.contains(&link(program)))
                .map(|program| {
                    format!(
                        "docs/modules/{module}.md does not link what {program} may do: \
                         [`{program}`](../rights/{program}.md)"
                    )
                }),
        );
    }
    wrong
}

/// The page of `module` under `docs/modules`, if there is one.
fn module_page(module: &str) -> Option<String> {
    std::fs::read_to_string(Path::new(MODULE_PAGES).join(format!("{module}.md"))).ok()
}

/// Whether `text` names the unit of `program`, `<program>.service`, as a
/// word of its own: not the end of another unit's name.
fn names_unit(text: &str, program: &str) -> bool {
    let unit = format!("{program}.service");
    text.match_indices(&unit).any(|(at, _)| {
        text[..at]
            .chars()
            .next_back()
            .is_none_or(|before| !(before.is_ascii_alphanumeric() || "-_@.".contains(before)))
    })
}

/// What is wrong of the manual's Desktop pages, `pages` by name, against
/// `laid`: each listing of a program a page is about -- `atomos-<page>`,
/// `atomos-<page>-<part>`, or one whose unit the page names -- that the
/// page does not link, by the page `read` gives.
fn unlinked_in_the_manual(
    laid: &BTreeMap<String, Laid>,
    pages: &[String],
    read: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut wrong = Vec::new();
    for page in pages {
        let about = format!("atomos-{page}");
        let text = read(page).unwrap_or_default();
        let programs: Vec<&String> = laid
            .keys()
            .filter(|program| {
                program.as_str() == about
                    || program
                        .strip_prefix(about.as_str())
                        .is_some_and(|part| part.starts_with('-'))
                    || names_unit(&text, program)
            })
            .collect();
        if programs.is_empty() {
            continue;
        }
        wrong.extend(
            programs
                .into_iter()
                .filter(|program| !text.contains(&format!("docs/rights/{program}.md)")))
                .map(|program| {
                    format!(
                        "manual/src/desktop/{page}.md does not link what {program} may do: \
                         its page, docs/rights/{program}.md"
                    )
                }),
        );
    }
    wrong
}

/// The manual's Desktop page `page`, where there is one.
fn desktop_page(page: &str) -> Option<String> {
    std::fs::read_to_string(Path::new(DESKTOP_PAGES).join(format!("{page}.md"))).ok()
}

/// Verifies: REQ-SEC-283.
/// Every program an example machine runs has its page under `docs/rights`,
/// the listing its build lays, and no page is there that no build lays;
/// the index names each; the page of every module that lays one links
/// it; a page of the manual's Desktop links each program it is about; and
/// what each listing says it may never do, and the address families it
/// may open a socket in, is what the unit laid beside it says: decision
/// 0411 item 5 ("In the manual"); rules 1 and 3.
#[test]
fn every_program_s_listing_is_its_page_and_its_module_s_page_links_it() {
    let laid = listings_laid();
    assert!(
        laid.contains_key("atomos-time"),
        "no listing of the time service: {:?}",
        laid.keys().collect::<Vec<_>>()
    );
    let _ = hold_pages(&laid, Path::new(PAGES));
    golden::held(Path::new(PAGES).join(INDEX), listings_index(&laid));
    let mut wrong = unlaid(&laid, &pages_in(Path::new(PAGES)));
    wrong.extend(unlinked(&laid, module_page));
    wrong.extend(unlinked_in_the_manual(
        &laid,
        &pages_in(Path::new(DESKTOP_PAGES)),
        desktop_page,
    ));
    wrong.extend(walls_unheld(&laid));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A service a developer declares for their project, as the office's
/// developer's answers the free space under a path it reads (realuse-r20):
/// its account, its program, its port from the network, what it reads, and
/// a device its configuration grants it, on a machine whose pool keeps what
/// it keeps.
const DECLARED: common::Case<'static> = (
    common::RELEASE_PAGE.0,
    "networks:\n  - network: home\nservices:\n  - name: freespace\n    command: \
     [/usr/bin/socat, \"TCP-LISTEN:9123,fork\", \"EXEC:/usr/bin/df\"]\n    speaks: \
     [tcp/9123]\n    reachable_from: [home]\n    reads: [/srv/work/releases]\n    devices: \
     [gpio]\npools:\n  - name: data\n    disks: 1\n",
);

/// Verifies: REQ-SEC-283.
/// A service the configuration declares is listed as its build lays it:
/// what `atomos coverage show` shows of it before the machine is built --
/// the listing made from the configuration alone
/// (`atomos_modules::services::rights`) -- is the listing the build lays
/// beside its unit, byte for byte, and its golden copy: the brief
/// rightspage's item 4 (one description, held by a test). Technique: the
/// two ways to the listing, compared. Oracle: the image the build wrote.
#[test]
fn a_declared_service_s_listing_is_what_its_build_lays() {
    let built = common::built_on(DECLARED.0, DECLARED.1);
    let [declared] = built.config.services.as_slice() else {
        panic!("one service: {:?}", built.config.services);
    };
    let shown = atomos_modules::services::rights(&built.config, declared)
        .expect("every grant reasoned")
        .text();
    let laid = built.text(&atomos_programs::rights_listing("freespace"));
    assert_eq!(shown, laid);
    // Where the firewall's one list opens it, and what holds what it
    // keeps: what its module knows and its manifest does not.
    for said in [
        "- tcp/9123 opened from the network home: the firewall's one list of openings opens it",
        "- /var/lib/freespace on the dataset data/freespace: what it keeps there outlives a boot",
    ] {
        assert!(laid.contains(said), "{said:?}:\n{laid}");
    }
    golden::held(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/rights/freespace.md"),
        &laid,
    );
}

/// Two listings laid, `thing` of the module `things` and `other` of
/// `others`, each a line: what the breakers below plant against.
fn planted() -> BTreeMap<String, Laid> {
    [("thing", "things"), ("other", "others")]
        .into_iter()
        .map(|(name, module)| {
            (
                name.to_owned(),
                Laid {
                    module: module.to_owned(),
                    from: "office/gate.atomos.yaml".to_owned(),
                    text: format!("# What {name} may do\n"),
                    unit: None,
                },
            )
        })
        .collect()
}

/// Verifies: REQ-SEC-283.
/// The ways the pages and the builds disagree, each named: a page that is
/// not what its build lays, or is not there; a page no build lays any
/// longer; and a module page that does not link a listing of its module's
/// -- or a module that lays one and has no page. The breakers of the test
/// above, on pages of their own: a page out of date, or gone, fails the
/// run with its name -- or, blessing, is written anew. Technique: breaker.
/// Oracle: the disagreements planted.
#[test]
fn a_page_no_build_lays_and_a_listing_its_module_s_page_does_not_link_are_named() {
    let laid = planted();
    let pages = tempfile::tempdir().expect("a directory");
    std::fs::write(pages.path().join("thing.md"), "# What thing may do\n").expect("a page");
    std::fs::write(pages.path().join("other.md"), "# What other may do\n").expect("a page");
    assert_eq!(hold_pages(&laid, pages.path()), 0);
    let other = pages.path().join("other.md");
    std::fs::write(&other, "# What other may do, by hand\n").expect("a page");
    // Compared, the run fails naming the page and what differs; blessed,
    // the page alone is written anew.
    match held_ending(&laid, pages.path()) {
        Held::Refused(text) => assert!(
            text.contains("other.md") && text.contains("by hand"),
            "{text}"
        ),
        Held::Written(written) => assert_eq!(written, 1),
    }
    std::fs::write(&other, "# What other may do\n").expect("a page");
    std::fs::remove_file(pages.path().join("thing.md")).expect("the page taken away");
    match held_ending(&laid, pages.path()) {
        Held::Refused(text) => assert!(text.contains("thing.md is not there"), "{text}"),
        Held::Written(written) => assert_eq!(written, 1),
    }
    assert_eq!(
        unlaid(&laid, &["gone".to_owned(), "thing".to_owned()]),
        [
            "docs/rights/gone.md is the listing of no program an example machine or a golden \
             case lays: take it away"
        ]
    );
    let linking = |module: &str| match module {
        "things" => Some(format!("See [`thing`]{}.", link("thing"))),
        "others" => Some("Nothing linked.".to_owned()),
        _ => None,
    };
    assert_eq!(
        unlinked(&laid, linking),
        ["docs/modules/others.md does not link what other may do: \
          [`other`](../rights/other.md)"]
    );
    assert_eq!(
        unlinked(&laid, |_| None),
        [
            "the module others lays other, and has no page docs/modules/others.md to link them \
             from",
            "the module things lays thing, and has no page docs/modules/things.md to link them \
             from",
        ]
    );
    assert!(
        listings_index(&laid).contains(
            "| [`thing`](thing.md) | [`things`](../modules/things.md) | `office/gate.atomos.yaml` |"
        ),
        "{}",
        listings_index(&laid)
    );
}

/// Verifies: REQ-SEC-283.
/// A program granted a path to write with no reason gets no unit: the unit
/// writer lays a unit only with its listing beside it, and refuses with the
/// grant and the key its manifest reasons it by, the image untouched; the
/// same program, the reason given, is laid with the reason in its listing
/// (decision 0411, rule 3). Technique: breaker, the reason taken away and
/// given. Oracle: the image the writer wrote.
#[test]
fn a_unit_whose_grant_has_no_reason_is_not_written() {
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modules::systemd::{self, Service};

    let mut program = atomos_program_manifest::ProgramManifest::new("thing", "A thing")
        .running(&["/usr/bin/thing"]);
    program.user = atomos_program_manifest::User::Fixed("thing".to_owned());
    program.writable = vec!["/srv/data".to_owned()];
    let mut image = Rootfs::new();
    let refused = systemd::install(&mut image, systemd::ID, &Service::declared(program.clone()))
        .expect_err("no reason, no unit");
    let said = refused.to_string();
    assert!(
        said.contains("thing is granted /srv/data") && said.contains("by \"/srv/data\""),
        "{said}"
    );
    assert!(image.entries().is_empty(), "{:?}", image.entries().keys());
    program.reason("/srv/data", "it keeps what it makes there");
    systemd::install(&mut image, systemd::ID, &Service::declared(program))
        .expect("every grant reasoned");
    assert!(image.exists("/etc/systemd/system/thing.service"));
    let listing = String::from_utf8_lossy(
        image
            .read(&atomos_programs::rights_listing("thing"))
            .expect("its listing"),
    )
    .into_owned();
    assert!(
        listing.contains("- /srv/data, to write: it keeps what it makes there"),
        "{listing}"
    );
}

/// Verifies: REQ-SEC-283.
/// The breakers of the manual's Desktop pages and of the goldens' listings:
/// a page of the manual's Desktop that does not link a part it is about is
/// named, a program another page's name only begins is no part of it; and
/// a listing only a module's golden case lays is taken from it, by its
/// module, up to the next file the golden says, while one an example lays
/// already is left as the example laid it. Technique: breaker. Oracle: the
/// pages and the golden planted.
#[test]
fn a_desktop_page_that_does_not_link_its_parts_and_a_golden_s_listing_are_found() {
    let laid = planted();
    // A part a manual's Desktop page is about, its listing unlinked there.
    let parts: BTreeMap<String, Laid> = [
        "atomos-shell-panel",
        "atomos-shellfish",
        "atomos-clocks",
        "atomos-drawing",
        "drawing",
    ]
    .into_iter()
    .map(|name| {
        (
            name.to_owned(),
            Laid {
                module: "desktop".to_owned(),
                from: "laptop/desk.atomos.yaml".to_owned(),
                text: String::new(),
                unit: None,
            },
        )
    })
    .collect();
    let desktop = |page: &str| match page {
        "shell" => Some(
            "See [panel](https://example.org/docs/rights/atomos-shell-panel.md). It draws by \
             `atomos-drawing.service`."
                .to_owned(),
        ),
        "clocks" => Some("No link.".to_owned()),
        _ => None,
    };
    assert_eq!(
        unlinked_in_the_manual(
            &parts,
            &["clocks".to_owned(), "files".to_owned(), "shell".to_owned()],
            desktop
        ),
        [
            "manual/src/desktop/clocks.md does not link what atomos-clocks may do: its page, \
             docs/rights/atomos-clocks.md",
            "manual/src/desktop/shell.md does not link what atomos-drawing may do: its page, \
             docs/rights/atomos-drawing.md",
        ]
    );
    assert!(names_unit("by `atomos-drawing.service`.", "atomos-drawing"));
    assert!(!names_unit("by `atomos-drawing.service`.", "drawing"));
    // A listing only a golden case lays is taken from it, by its module,
    // up to the next file the golden says; one an example lays already is
    // left as the example laid it.
    let goldens = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(goldens.path().join("time")).expect("a module's goldens");
    std::fs::write(
        goldens.path().join("time/served.txt"),
        format!(
            "== /etc/systemd/system/atomos-time-serve.service  file, 0644, 0:0\n[Unit]\n== \
             /etc/x  file, 0644, 0:0\nx\n== {RIGHTS_LISTINGS}/atomos-time-serve.md  file, \
             0644, 0:0\n# What atomos-time-serve may do\n\nServe.\n== \
             {RIGHTS_LISTINGS}/thing.md  file, 0644, 0:0\n# Another\n"
        ),
    )
    .expect("a golden");
    let mut found = laid.clone();
    listings_of_the_goldens(&mut found, goldens.path());
    assert_eq!(
        found.get("atomos-time-serve"),
        Some(&Laid {
            module: "time".to_owned(),
            from: "tests/golden/time/served.txt".to_owned(),
            text: "# What atomos-time-serve may do\n\nServe.\n".to_owned(),
            unit: Some("[Unit]\n".to_owned()),
        })
    );
    assert_eq!(found.get("thing"), laid.get("thing"));
}

/// Verifies: REQ-SEC-283.
/// The breakers of holding a listing's walls to its unit's: a listing that
/// says it may hold no capability beside a unit that bounds none, one that
/// says families its unit does not name, a unit's line that keeps it from
/// something its listing does not say -- a path its unit hides among them
/// -- a path its listing says it may never reach that its unit does not
/// hide, and one laid with no unit beside it, are each named; a listing
/// that says what its unit says is not.
/// Technique: breaker -- the container host's unit, which says none of the
/// baseline, beside a listing of the whole baseline. Oracle: the lines
/// planted.
#[test]
fn a_listing_that_says_other_walls_than_its_unit_is_named() {
    let held = "[Service]\nNoNewPrivileges=yes\nCapabilityBoundingSet=\n\
                RestrictAddressFamilies=AF_UNIX AF_INET\nProtectHome=yes\n\
                SystemCallFilter=@system-service\nSystemCallFilter=~@privileged\n\
                RestrictNamespaces=user mnt\nDevicePolicy=closed\n\
                InaccessiblePaths=-/etc/kea -/run/kea\n";
    let listing = "## The network it reaches\n\n- sockets of AF_UNIX, AF_INET: the address \
                   families\n\n## What it may never do\n\n- gain a privilege its parent did not \
                   have: no program\n- hold a capability: it is granted none\n- see the \
                   persons' homes: no\n- make the calls of @privileged: no\n- make a namespace \
                   but of user mnt: its case\n- reach a device it is not granted: every \
                   device\n- reach /etc/kea: another program's\n- reach /run/kea: another \
                   program's\n";
    assert_eq!(
        walls_otherwise("thing", listing, held),
        Vec::<String>::new()
    );
    // A line the unit says beyond its listing's, and one taken away.
    let more = format!("{held}ProtectClock=yes\n").replace("ProtectHome=yes\n", "");
    assert_eq!(
        walls_otherwise("thing", listing, &more),
        [
            "thing: its unit says \"ProtectClock=yes\", and its listing does not say \"- set the \
             clock, or read its discipline: \"",
            "thing: its listing says \"- see the persons' homes: no\", which no line of its unit \
             says",
        ]
    );
    // A path its unit hides beyond its listing's, and one its listing says
    // that its unit no longer hides.
    let hides = |paths: &str| held.replace("-/etc/kea -/run/kea", paths);
    assert_eq!(
        walls_otherwise("thing", listing, &hides("-/etc/kea -/run/kea -/srv/x")),
        [
            "thing: its unit says \"InaccessiblePaths=-/etc/kea -/run/kea -/srv/x\", and its \
          listing does not say \"- reach /srv/x: \""
        ]
    );
    assert_eq!(
        walls_otherwise("thing", listing, &hides("-/etc/kea")),
        [
            "thing: its listing says \"- reach /run/kea: another program's\", which no line of \
          its unit says"
        ]
    );
    let lifted = "[Service]\nUser=root\nDelegate=yes\n";
    assert_eq!(
        walls_otherwise("k3s", listing, lifted),
        [
            "k3s: its listing says \"- gain a privilege its parent did not have: no program\", \
             which no line of its unit says",
            "k3s: its listing says \"- hold a capability: it is granted none\", which no line of \
             its unit says",
            "k3s: its listing says \"- see the persons' homes: no\", which no line of its unit says",
            "k3s: its listing says \"- make the calls of @privileged: no\", which no line of its \
             unit says",
            "k3s: its listing says \"- make a namespace but of user mnt: its case\", which no \
             line of its unit says",
            "k3s: its listing says \"- reach a device it is not granted: every device\", which \
             no line of its unit says",
            "k3s: its listing says \"- reach /etc/kea: another program's\", which no line of its \
             unit says",
            "k3s: its listing says \"- reach /run/kea: another program's\", which no line of its \
             unit says",
            "k3s: its unit's address families are said \"- sockets of every address family: \" \
             nowhere in its listing",
        ]
    );
    let mut laid = planted();
    laid.retain(|name, _| name == "thing");
    assert_eq!(
        walls_unheld(&laid),
        [
            "thing: office/gate.atomos.yaml lays its listing and no unit \
          /etc/systemd/system/thing.service beside it"
        ]
    );
}
