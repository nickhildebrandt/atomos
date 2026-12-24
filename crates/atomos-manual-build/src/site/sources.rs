// SPDX-License-Identifier: Apache-2.0

//! `site/site.yaml`, read: the project's addresses, its pages, the figures it
//! quotes from the measurements, the claims it makes, and what the start
//! page shows of the repository -- a machine's file, the terminals that
//! play the documentation's tested transcripts, and the pictures. Read by
//! the project's YAML reader (decision 0126), every field known, and held
//! to what the rest of the build relies on: an address that ends in `/`, a
//! name a template can say, one place for every figure.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;

use super::{Error, read};

/// The file, beneath the site's sources.
pub(super) const FILE: &str = "site.yaml";

/// What `site.yaml` says.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Site {
    /// What atomos is, in one sentence: the start page's heading and
    /// title.
    pub(super) claim: String,
    /// What it does, said after the claim: the description of a page that
    /// has none of its own, and with the claim the structured data's.
    pub(super) description: String,
    /// The public repository.
    pub(super) repository: String,
    /// Where a file of the repository is shown, with its final `/`.
    pub(super) files: String,
    /// The pages, in the order they are written.
    pub(super) pages: Vec<Page>,
    /// The address of the page the server answers an address that has
    /// none with: a page of `pages`, its links written from the site's root
    /// on the server, as it is sent at any address.
    pub(super) missing: String,
    /// The terminals the start page plays, each a transcript of the page
    /// its terminal names.
    pub(super) terminals: Vec<Terminal>,
    /// The pictures the start page shows, each from the workspace.
    pub(super) pictures: Vec<Picture>,
    /// The figures quoted from the measurements.
    pub(super) figures: Vec<Figure>,
    /// The claims the pages make.
    pub(super) claims: Vec<Claim>,
}

/// A page of the site.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    /// Its template, in `templates/`.
    pub(super) template: String,
    /// Its address beneath the site's: empty for the start page, ending in
    /// `/` for a directory's `index.html`, or a file's name.
    pub(super) address: String,
    /// Its title; without one, the site's claim, its full stop left off.
    pub(super) title: Option<String>,
    /// What a search engine shows of it; without it, the site's
    /// description.
    pub(super) description: Option<String>,
    /// Whether a search engine is to keep it: in the sitemap, with its
    /// canonical address.
    #[serde(default = "indexed")]
    pub(super) indexed: bool,
}

/// A page is indexed unless it says otherwise.
const fn indexed() -> bool {
    true
}

/// A terminal of the start page: where its transcript is in the
/// documentation, whose tests hold it to what the program says.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Terminal {
    /// Its name in the templates, `terminals.<id>`.
    pub(super) id: String,
    /// The page, from the workspace.
    pub(super) source: String,
    /// The line it starts with, whole: the command, or the first line a
    /// run says.
    pub(super) command: String,
    /// The start of the first line not shown; without it, the transcript
    /// runs to the end of its block.
    pub(super) until: Option<String>,
    /// What its bar says it is: the command.
    pub(super) title: String,
    /// What it shows, for a reader who does not see it.
    pub(super) about: String,
}

/// A picture of the start page: a PNG of the workspace, or a QEMU test's
/// reference picture of a machine's screen, written at each of `widths` it
/// is as wide as, or wider than; or one not made yet, and who makes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Picture {
    /// Its name in the templates, `pictures.<id>`.
    pub(super) id: String,
    /// The PNG, or the screen (`.ppm.gz`), from the workspace.
    pub(super) source: Option<String>,
    /// Who makes it, where it is not made yet: a gap the page marks and
    /// only a draft is built with.
    pub(super) pending: Option<String>,
    /// What it shows, for a reader who does not see it.
    pub(super) alt: String,
    /// What it is and where it comes from, said beneath it: for a screen,
    /// the test that holds the machine to it.
    pub(super) caption: Option<String>,
    /// The widths it is written at, in pixels, the narrowest first.
    #[serde(default)]
    pub(super) widths: Vec<u32>,
    /// Whether it is loaded with the page, which is then measured with it,
    /// rather than once a reader scrolls to it.
    #[serde(default)]
    pub(super) eager: bool,
}

/// A figure, and where in which measurement it is; or one not measured
/// yet, and who measures it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Figure {
    /// Its name in the templates, `figures.<id>`.
    pub(super) id: String,
    /// The measurement, from the workspace.
    pub(super) source: Option<String>,
    /// Who measures it, where it is not measured yet: a gap the page marks
    /// and only a draft is built with.
    pub(super) pending: Option<String>,
    /// The start of the table row it is in.
    pub(super) row: Option<String>,
    /// Its cell in that row, counted from 1 after the row's first.
    pub(super) cell: Option<usize>,
    /// The text before it and after it, on one line.
    pub(super) between: Option<Vec<String>>,
    /// Text of the line after which it is looked for, where a measurement
    /// holds the same row or words more than once: `After, the same machine`.
    pub(super) after: Option<String>,
}

/// Where a figure is, once its fields are read together.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Place<'a> {
    /// Nowhere yet: who measures it.
    Pending {
        /// Who.
        by: &'a str,
    },
    /// The cell of a table row.
    Cell {
        /// The start of the row.
        row: &'a str,
        /// The cell, from 1 after the row's first.
        cell: usize,
    },
    /// Between two pieces of text on one line.
    Between {
        /// The text before.
        before: &'a str,
        /// The text after.
        after: &'a str,
    },
}

impl Figure {
    /// Where the figure is: a cell, or between two texts, of a
    /// measurement -- one of them, whole; or nowhere yet, and nothing else
    /// said.
    pub(super) fn place(&self) -> Option<Place<'_>> {
        if let Some(by) = &self.pending {
            let unplaced = self.source.is_none()
                && self.row.is_none()
                && self.cell.is_none()
                && self.between.is_none()
                && self.after.is_none();
            return (unplaced && !by.trim().is_empty()).then_some(Place::Pending { by });
        }
        self.source.as_ref()?;
        match (&self.row, self.cell, self.between.as_deref()) {
            (Some(row), Some(cell), None) if cell > 0 => Some(Place::Cell { row, cell }),
            (None, None, Some([before, after])) if !before.is_empty() && !after.is_empty() => {
                Some(Place::Between { before, after })
            }
            _ => None,
        }
    }
}

/// A claim the pages make.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    /// Its name, as `data-claim` says it.
    pub(super) id: String,
    /// The roadmap rows that build it.
    pub(super) rows: Vec<String>,
    /// The decisions its words were written from, each its file's name
    /// without `.md`.
    pub(super) decisions: Vec<String>,
}

/// `site.yaml` in `source`, read and held to its rules.
pub(super) fn site(source: &Path) -> Result<Site, Error> {
    let path = source.join(FILE);
    let site: Site = atomos_yaml::read(&read(&path)?).map_err(|error| Error::Malformed {
        path: path.clone(),
        why: atomos_error::said(&error),
    })?;
    let faults = faults(&site);
    if faults.is_empty() {
        Ok(site)
    } else {
        Err(Error::Malformed {
            path,
            why: faults.join("; "),
        })
    }
}

/// What `site` breaks of the rules the build relies on.
fn faults(site: &Site) -> Vec<String> {
    let mut found = Vec::new();
    if !site.files.starts_with("https://") || !site.files.ends_with('/') {
        found.push(format!(
            "`files` is to be an https:// address that ends in `/`, not {:?}",
            site.files
        ));
    }
    let mut templates = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for page in &site.pages {
        if !templates.insert(page.template.as_str()) || !addresses.insert(page.address.as_str()) {
            found.push(format!(
                "the page {:?} at {:?} is listed twice",
                page.template, page.address
            ));
        }
        let named = Path::new(&page.template);
        let html = named
            .extension()
            .is_some_and(|extension| extension == "html");
        if !(html && said(page.template.trim_end_matches(".html"))) {
            found.push(format!(
                "the page's template {:?} is to be a name of letters, digits and `_` ending \
                 in .html",
                page.template
            ));
        }
        if page.address.starts_with('/') || page.address.contains("..") {
            found.push(format!(
                "the page's address {:?} is to be beneath the site's, never above it",
                page.address
            ));
        }
    }
    let listed = site.pages.iter().any(|page| page.address == site.missing);
    if !listed || site.missing.is_empty() || site.missing.ends_with('/') {
        found.push(format!(
            "`missing` is to be the address of a page listed, a file's, not {:?}",
            site.missing
        ));
    }
    let mut figures = BTreeSet::new();
    for figure in &site.figures {
        if !said(&figure.id) || !figures.insert(figure.id.as_str()) {
            found.push(format!(
                "the figure {:?} is to have a name of letters, digits and `_`, once",
                figure.id
            ));
        }
        if figure.place().is_none() {
            found.push(format!(
                "the figure {:?} is to say its `source` and either `row` and a `cell` from 1, \
                 or `between` two texts; or only who measures it, `pending`",
                figure.id
            ));
        }
    }
    found.extend(shown_faults(site));
    let mut claims = BTreeSet::new();
    for claim in &site.claims {
        if !said(&claim.id) || !claims.insert(claim.id.as_str()) {
            found.push(format!(
                "the claim {:?} is to have a name of letters, digits and `_`, once",
                claim.id
            ));
        }
        if claim.rows.is_empty() {
            found.push(format!(
                "the claim {:?} names no roadmap row that builds it",
                claim.id
            ));
        }
    }
    found
}

/// What the terminals and the pictures of `site` break of its rules.
fn shown_faults(site: &Site) -> Vec<String> {
    let mut found = Vec::new();
    let mut terminals = BTreeSet::new();
    for terminal in &site.terminals {
        if !said(&terminal.id) || !terminals.insert(terminal.id.as_str()) {
            found.push(format!(
                "the terminal {:?} is to have a name of letters, digits and `_`, once",
                terminal.id
            ));
        }
    }
    let mut pictures = BTreeSet::new();
    for picture in &site.pictures {
        if !said(&picture.id) || !pictures.insert(picture.id.as_str()) {
            found.push(format!(
                "the picture {:?} is to have a name of letters, digits and `_`, once",
                picture.id
            ));
        }
        if picture.alt.trim().is_empty() {
            found.push(format!(
                "the picture {:?} is to say what it shows, in `alt`",
                picture.id
            ));
        }
        if let Some(by) = &picture.pending {
            if picture.source.is_some() || !picture.widths.is_empty() || by.trim().is_empty() {
                found.push(format!(
                    "the picture {:?} is either made, with its `source` and `widths`, or not \
                     yet, saying only who makes it, `pending`",
                    picture.id
                ));
            }
            continue;
        }
        if picture.source.is_none() {
            found.push(format!(
                "the picture {:?} is to name its `source`, or who makes it, `pending`",
                picture.id
            ));
        }
        let rising = picture.widths.windows(2).all(|pair| pair[0] < pair[1]);
        if picture.widths.first().is_none_or(|first| *first == 0) || !rising {
            found.push(format!(
                "the picture {:?} is to name its widths, each more than 0 and wider than the \
                 one before",
                picture.id
            ));
        }
    }
    found
}

/// Whether `name` is one a template can say as `figures.<name>`: letters,
/// digits and `_`, not starting with a digit.
fn said(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| !first.is_ascii_digit())
        && name.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
        })
}

#[cfg(test)]
mod tests {
    use super::{FILE, Place, site};
    use crate::site::Error;

    /// A `site.yaml` with `figures` and `claims` as given, and the rest
    /// sound.
    fn written(figures: &str, claims: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(
            directory.path().join(FILE),
            format!(
                "claim: c\n\
                 description: d\n\
                 repository: https://example.org/r\n\
                 files: https://example.org/r/blob/main/\n\
                 pages:\n  - {{template: index.html, address: '', title: t, description: d}}\n\
                 \x20 - {{template: missing.html, address: 404.html, title: t, description: d, \
                 indexed: false}}\n\
                 missing: 404.html\n\
                 terminals:\n  - {{id: t, source: site/terminals.md, command: $ atomos, until: x, \
                 title: atomos, about: a}}\n\
                 \x20 - {{id: u, source: site/terminals.md, command: $ atomos u, title: u, about: u}}\n\
                 pictures:\n  - {{id: p, source: x.png, alt: a window, widths: [320, 640]}}\n\
                 \x20 - {{id: q, pending: the lane that captures it, alt: a desktop}}\n\
                 figures:{figures}\n\
                 claims:{claims}\n"
            ),
        )
        .expect("written");
        directory
    }

    #[test]
    fn a_sound_file_is_read_with_its_figures_in_their_places() {
        let directory = written(
            "\n  - {id: a, source: m.md, row: '| x |', cell: 2}\
             \n  - {id: b_2, source: m.md, between: ['is ', ' s']}\
             \n  - {id: d, pending: the lane that measures it}",
            "\n  - {id: c, rows: [M1.1], decisions: []}",
        );
        let read = site(directory.path()).expect("read");
        assert_eq!(read.pages.len(), 2);
        assert!(read.pages[0].indexed);
        assert!(!read.pages[1].indexed);
        assert_eq!(
            read.figures[0].place(),
            Some(Place::Cell {
                row: "| x |",
                cell: 2
            })
        );
        assert_eq!(
            read.figures[1].place(),
            Some(Place::Between {
                before: "is ",
                after: " s"
            })
        );
        assert_eq!(
            read.figures[2].place(),
            Some(Place::Pending {
                by: "the lane that measures it"
            })
        );
        assert_eq!(read.claims[0].rows, ["M1.1"]);
        assert_eq!(read.terminals[0].until.as_deref(), Some("x"));
        assert_eq!(read.terminals[1].until, None);
        assert_eq!(read.pictures[0].widths, [320, 640]);
        assert_eq!(
            read.pictures[1].pending.as_deref(),
            Some("the lane that captures it")
        );
        assert!(read.pictures[1].source.is_none() && read.pictures[1].widths.is_empty());
        assert!(!read.pictures[0].eager);
    }

    #[test]
    fn every_fault_of_the_file_is_named_at_once() {
        let directory = written(
            "\n  - {id: a, source: m.md, row: '| x |', cell: 0}\
             \n  - {id: a, source: m.md, between: ['', ' s']}\
             \n  - {id: 9x, source: m.md, row: '| x |', between: ['a', 'b']}\
             \n  - {id: e, pending: someone, source: m.md}\
             \n  - {id: f, pending: ' '}\
             \n  - {id: g, row: '| x |', cell: 1}",
            "\n  - {id: c, rows: [], decisions: []}\n  - {id: c, rows: [M1.1], decisions: []}",
        );
        let text = std::fs::read_to_string(directory.path().join(FILE))
            .expect("written")
            .replace("https://example.org/r/blob/main/", "http://example.org/r")
            .replace("address: 404.html", "address: /404.html")
            .replace("template: missing.html", "template: Index.htm")
            .replace("missing: 404.html", "missing: about/")
            .replace("id: u,", "id: t,")
            .replace(
                "alt: a window, widths: [320, 640]",
                "alt: ' ', widths: [640, 320]",
            )
            .replace(
                "pictures:\n",
                "pictures:\n  - {id: P, source: y.png, alt: y, widths: []}\n\
                 \x20 - {id: r, alt: r, widths: [1]}\n\
                 \x20 - {id: s, pending: someone, source: s.png, alt: s}\n\
                 \x20 - {id: t2, pending: ' ', alt: t}\n",
            );
        std::fs::write(directory.path().join(FILE), text).expect("written");
        let Err(Error::Malformed { why, .. }) = site(directory.path()) else {
            panic!("refused");
        };
        for fault in [
            "`files` is to be an https:// address that ends in `/`, not \"http://example.org/r\"",
            "the page's template \"Index.htm\" is to be a name",
            "the page's address \"/404.html\" is to be beneath the site's",
            "the figure \"a\" is to say its `source` and either `row` and a `cell` from 1",
            "the figure \"e\" is to say its `source`",
            "the figure \"f\" is to say its `source`",
            "the figure \"g\" is to say its `source`",
            "the figure \"a\" is to have a name of letters, digits and `_`, once",
            "the figure \"9x\" is to have a name",
            "the figure \"9x\" is to say its `source` and either",
            "the claim \"c\" names no roadmap row",
            "the claim \"c\" is to have a name of letters, digits and `_`, once",
            "`missing` is to be the address of a page listed, a file's, not \"about/\"",
            "the terminal \"t\" is to have a name of letters, digits and `_`, once",
            "the picture \"P\" is to have a name of letters, digits and `_`, once",
            "the picture \"P\" is to name its widths, each more than 0",
            "the picture \"p\" is to name its widths, each more than 0",
            "the picture \"p\" is to say what it shows, in `alt`",
            "the picture \"r\" is to name its `source`, or who makes it, `pending`",
            "the picture \"s\" is either made, with its `source` and `widths`, or not yet",
            "the picture \"t2\" is either made",
        ] {
            assert!(why.contains(fault), "{fault}: {why}");
        }
    }

    #[test]
    fn a_page_listed_twice_or_climbing_out_is_refused() {
        let directory = written("", "");
        let text = std::fs::read_to_string(directory.path().join(FILE))
            .expect("written")
            .replace(
                "template: missing.html, address: 404.html",
                "template: index.html, address: ../x",
            );
        std::fs::write(directory.path().join(FILE), text).expect("written");
        let Err(Error::Malformed { why, .. }) = site(directory.path()) else {
            panic!("refused");
        };
        assert!(
            why.contains("the page \"index.html\" at \"../x\" is listed twice"),
            "{why}"
        );
        assert!(
            why.contains("the page's address \"../x\" is to be beneath"),
            "{why}"
        );
    }

    #[test]
    fn a_file_the_reader_refuses_or_that_is_not_there_is_named() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(
            site(directory.path()),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        std::fs::write(directory.path().join(FILE), "url: [").expect("written");
        let Err(Error::Malformed { path, .. }) = site(directory.path()) else {
            panic!("refused");
        };
        assert_eq!(path, directory.path().join(FILE));
    }
}
