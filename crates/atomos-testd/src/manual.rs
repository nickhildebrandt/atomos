// SPDX-License-Identifier: Apache-2.0

//! A page of the atomos Manual as its HTML build writes it (decision 0070),
//! read for what a browser loads with it: every reference of its own -- an
//! `href` or a `src`, in double or single quotes -- and the search index
//! mdBook names in a script of the page, `path_to_searchindex_js`, which a
//! browser loads only when the search is opened.
//!
//! Not an HTML parser: the build held every page to its links already, with
//! html5ever (`cargo xtask validate manual`). What the machine is asked is
//! whether the tree arrived whole, so the reader takes the attributes as the
//! build writes them and leaves the rest: a reference with a scheme --
//! `https:`, `mailto:`, `data:` -- or one to a fragment of the page alone is
//! none of the machine's files, and a query or a fragment after a path is not
//! part of the file.

/// What a page loads or links to on the machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Loads {
    /// Each file a reference names, relative to the page, once each: the
    /// `href`s in the page's order, then the `src`s.
    pub references: Vec<String>,
    /// The search index the page names, relative to it: none on a page
    /// built without search.
    pub search_index: Option<String>,
}

atomos_error::error! {
    /// Why a page could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// An attribute's value, or the search index's name, whose quote is
        /// never closed: from there to the end, nothing is a reference.
        #[error("the value at byte {0} is never closed")]
        Unclosed(usize),
    }
}

/// Where the page's script names its search index.
const SEARCH_INDEX: &str = "path_to_searchindex_js = ";

/// What the page `html` loads or links to.
///
/// # Errors
///
/// [`Error::Unclosed`] where a value's quote is never closed.
pub fn read(html: &str) -> Result<Loads, Error> {
    let mut loads = Loads::default();
    for name in ["href=", "src="] {
        let mut from = 0;
        while let Some(found) = html[from..].find(name) {
            let at = from + found;
            from = at + name.len();
            // An attribute, not the end of another's name: `data-href=`.
            let starts = html[..at]
                .chars()
                .next_back()
                .is_none_or(|before| before.is_ascii_whitespace());
            if !starts {
                continue;
            }
            let Some((value, end)) = quoted(html, from)? else {
                continue;
            };
            from = end;
            if let Some(file) = of_the_machine(value)
                && !loads.references.iter().any(|known| known == file)
            {
                loads.references.push(file.to_owned());
            }
        }
    }
    if let Some(found) = html.find(SEARCH_INDEX) {
        let at = found + SEARCH_INDEX.len();
        loads.search_index = quoted(html, at)?.map(|(value, _)| value.to_owned());
    }
    Ok(loads)
}

/// The value quoted at byte `at` of `html` and the byte after its closing
/// quote; none where no quote opens there.
fn quoted(html: &str, at: usize) -> Result<Option<(&str, usize)>, Error> {
    let Some(quote) = html[at..]
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\''))
    else {
        return Ok(None);
    };
    let start = at + 1;
    let length = html[start..].find(quote).ok_or(Error::Unclosed(at))?;
    Ok(Some((&html[start..start + length], start + length + 1)))
}

/// The file `reference` names on the machine, without its query and
/// fragment; none where it names none -- another site, a scheme of its own,
/// a fragment of the page.
fn of_the_machine(reference: &str) -> Option<&str> {
    let file = reference.split(['?', '#']).next().unwrap_or_default();
    let schemed = file.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    (!file.is_empty() && !schemed && !file.starts_with("//")).then_some(file)
}

#[cfg(test)]
mod tests {
    use super::{Error, Loads, read};

    #[test]
    fn a_page_loads_its_own_files_and_names_its_search_index() {
        let page = "<link rel=\"stylesheet\" href=\"../css/general-e96d0476.css\">\n\
                    <a href=\"../index.html#top\">Home</a> <a href='clocks.html?x=1'>Clocks</a>\n\
                    <a href=\"https://atomos.ts13.de/\">site</a> <a href=\"#keys\">keys</a>\n\
                    <a href=\"mailto:someone\">x</a> <img src=\"data:image/png;base64,AA\">\n\
                    <a href=\"//cdn.example.com/x.js\">x</a> <a data-href=\"elsewhere.html\">\n\
                    <a href=\"../index.html\">again</a> <a href=\"\">empty</a> <a href=x>bare</a>\n\
                    <script src=\"../book-609e4cb8.js\"></script>\n\
                    <script>const path_to_searchindex_js = \"../searchindex-68f8ea27.js\";</script>\n";
        assert_eq!(
            read(page),
            Ok(Loads {
                references: [
                    "../css/general-e96d0476.css",
                    "../index.html",
                    "clocks.html",
                    "../book-609e4cb8.js",
                ]
                .map(str::to_owned)
                .to_vec(),
                search_index: Some("../searchindex-68f8ea27.js".to_owned()),
            })
        );
        // A page built without search names none.
        assert_eq!(
            read("<a href=\"a.html\">a</a>").map(|loads| loads.search_index),
            Ok(None)
        );
    }

    #[test]
    fn a_value_never_closed_is_refused_where_it_opens() {
        assert_eq!(read("<a href=\"a.html>"), Err(Error::Unclosed(8)));
        assert_eq!(
            read("path_to_searchindex_js = 'x.js"),
            Err(Error::Unclosed(25))
        );
        assert_eq!(
            Error::Unclosed(8).to_string(),
            "the value at byte 8 is never closed"
        );
    }
}
