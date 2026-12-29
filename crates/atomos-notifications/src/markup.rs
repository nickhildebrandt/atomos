// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A notification's body reduced to the markup the desktop shows: bold,
//! italic and underline, and text.
//!
//! The Desktop Notifications Specification (1.2, "Markup") lets a body
//! carry `<b>`, `<i>`, `<u>`, `<a href>` and `<img src alt>`, and asks a
//! server that does not show a tag to strip it. The desktop shows the
//! first three, as GNOME does; a link's text stays and its target goes --
//! a click in a notification opens the app that sent it, never an address
//! it names -- and an image is replaced by its `alt` text. Every other tag
//! is stripped, its text kept. What comes out is always well formed: each
//! tag closed in the order it was opened, every `&` an entity the toolkit
//! knows, every `<` and `>` of the text escaped, so that a body can neither
//! break the label it is shown in nor make it show what the sender did not
//! write as text.
//!
//! A body is bounded after it is reduced, never before ([`bounded`]): the
//! reduced markup is cut where a character, an entity or a tag ends, never
//! inside one, and the tags left open are closed within the bound. So the
//! bound is a bound on what is kept and shown, and a body bounded once is
//! bounded already -- read back from disk and bounded again, it is the
//! same, where cutting first and reducing after grew a body up to five
//! times past its bound and cut it again, inside an entity, at every
//! restart.
//!
//! Reducing costs a body's length, in time and in what it writes: a tag or
//! an entity is looked for no further than it may be long, and a tag
//! already open is not opened again -- `<b><b>x</b></b>` shows as
//! `<b>x</b>` would, and is written so -- so at most three are open at
//! once, and mending a crossing closes and reopens three at the most. Each
//! byte of a body writes five at the most (`&` is `&amp;`), and the tags
//! left open at its end twelve.

/// The tags kept.
const KEPT: [&str; 3] = ["b", "i", "u"];

/// The entities kept as they were written.
const ENTITIES: [&str; 5] = ["amp", "lt", "gt", "quot", "apos"];

/// The longest a tag may be before it is read as text: a `<` that opens
/// none, as in "a < b".
const LONGEST_TAG: usize = 256;

/// The longest an entity's name may be, `;` not counted, before its `&` is
/// read as text.
const LONGEST_ENTITY: usize = 10;

/// `body` reduced to the markup the desktop shows ([`reduced`]) and cut to
/// at most `bytes`: at the end of a character, an entity or a tag, the tags
/// still open closed after it, all within `bytes`. A body so bounded is
/// bounded already: `bounded(&bounded(body, n), n)` is `bounded(body, n)`.
#[must_use]
pub fn bounded(body: &str, bytes: usize) -> String {
    let markup = reduced(body);
    if markup.len() <= bytes {
        return markup;
    }
    // The longest prefix that fits with its open tags closed after it. A
    // token never makes that length shorter -- text and an opening tag add
    // to it, a closing tag adds what it no longer leaves to close -- so the
    // first token that does not fit ends it.
    let mut open: Vec<&str> = Vec::new();
    let mut closing = 0;
    let mut end = 0;
    while end < markup.len() {
        let rest = &markup[end..];
        let tag = &rest[..token(rest)];
        let (closes, opens) = match tag.strip_prefix('<') {
            Some(inside) => match inside.strip_prefix('/') {
                Some(name) => (Some(name.len() + 2), None),
                None => (None, Some(&inside[..inside.len() - 1])),
            },
            None => (None, None),
        };
        let closing_after = closing - closes.unwrap_or(0) + opens.map_or(0, |name| name.len() + 3);
        if end + tag.len() + closing_after > bytes {
            break;
        }
        end += tag.len();
        closing = closing_after;
        if closes.is_some() {
            open.pop();
        }
        open.extend(opens);
    }
    let mut out = markup[..end].to_owned();
    for name in open.iter().rev() {
        push_tag(&mut out, name, true);
    }
    out
}

/// How many bytes the first token of reduced markup `markup` takes: a tag
/// to its `>`, an entity to its `;`, or one character.
fn token(markup: &str) -> usize {
    let end = match markup.as_bytes().first() {
        Some(b'<') => markup.find('>'),
        Some(b'&') => markup.find(';'),
        _ => None,
    };
    end.map_or_else(
        || markup.chars().next().map_or(0, char::len_utf8),
        |end| end + 1,
    )
}

/// The tags open where a body has been read to: each kind once at the
/// most, in the order opened, and how many times each was opened again
/// while it was open -- not written, and closed by as many of its closing
/// tags, which are not written either.
#[derive(Debug, Default)]
struct Open {
    tags: Vec<&'static str>,
    again: [usize; KEPT.len()],
}

/// `body` reduced to the markup the desktop shows.
#[must_use]
pub fn reduced(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut open = Open::default();
    let mut rest = body;
    while let Some(at) = rest.find(['<', '&', '>']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix('>') {
            out.push_str("&gt;");
            rest = after;
        } else if rest.starts_with('&') {
            rest = entity(rest, &mut out);
        } else {
            rest = tag(rest, &mut out, &mut open);
        }
    }
    out.push_str(rest);
    while let Some(name) = open.tags.pop() {
        push_tag(&mut out, name, true);
    }
    out
}

/// The entity at the start of `text`, written to `out`, or `&amp;` where
/// it is none the toolkit knows; the text after it.
fn entity<'a>(text: &'a str, out: &mut String) -> &'a str {
    let after = &text[1..];
    // Looked for no further than a name may be long: a body of `&` without
    // a `;` costs its length, not its square.
    if let Some(end) = after
        .bytes()
        .take(LONGEST_ENTITY + 1)
        .position(|byte| byte == b';')
    {
        let name = &after[..end];
        let numeric = name
            .strip_prefix("#x")
            .map(|hex| u32::from_str_radix(hex, 16).ok())
            .or_else(|| {
                name.strip_prefix('#')
                    .map(|decimal| decimal.parse::<u32>().ok())
            });
        let known = match numeric {
            Some(code) => code.and_then(char::from_u32).is_some_and(|character| {
                !character.is_control() || matches!(character, '\t' | '\n')
            }),
            None => ENTITIES.contains(&name),
        };
        if known {
            out.push('&');
            out.push_str(name);
            out.push(';');
            return &after[end + 1..];
        }
    }
    out.push_str("&amp;");
    after
}

/// The tag at the start of `text`, kept, stripped or written as text; the
/// text after it.
fn tag<'a>(text: &'a str, out: &mut String, open: &mut Open) -> &'a str {
    let opens = text[1..]
        .trim_start_matches('/')
        .starts_with(|character: char| character.is_ascii_alphabetic());
    let Some(end) = tag_end(&text[1..]).filter(|end| opens && *end < LONGEST_TAG) else {
        out.push_str("&lt;");
        return &text[1..];
    };
    let inside = &text[1..=end];
    let after = &text[end + 2..];
    let (closing, inside) = match inside.strip_prefix('/') {
        Some(inside) => (true, inside),
        None => (false, inside),
    };
    let name = inside
        .split(|character: char| character.is_whitespace() || character == '/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if let Some(kind) = KEPT.iter().position(|kept| *kept == name) {
        let kept = KEPT[kind];
        let depth = open.tags.iter().position(|opened| *opened == kept);
        match (closing, depth) {
            // Open already: what follows shows as it would; counted, so
            // that its closing tag closes nothing.
            (false, Some(_)) => open.again[kind] += 1,
            (false, None) => {
                push_tag(out, kept, false);
                open.tags.push(kept);
            }
            (true, Some(_)) if open.again[kind] > 0 => open.again[kind] -= 1,
            (true, Some(depth)) => {
                // What was opened inside it is closed first, and opened
                // again after it, so that "<b>a<i>b</b>c</i>" keeps its
                // meaning.
                let inner: Vec<&'static str> = open.tags.drain(depth..).collect();
                for name in inner.iter().rev() {
                    push_tag(out, name, true);
                }
                for name in &inner[1..] {
                    push_tag(out, name, false);
                    open.tags.push(name);
                }
            }
            // A closing tag of none open: stripped.
            (true, None) => {}
        }
    } else if name == "img" && !closing {
        out.push_str(&reduced_text(&attribute(inside, "alt").unwrap_or_default()));
    }
    after
}

/// Where the tag that `text` is the inside of ends: its first `>` outside
/// a quoted attribute value, within [`LONGEST_TAG`] bytes. Looked for no
/// further: a body of `<` without a `>` costs its length, not its square.
fn tag_end(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, character) in text.char_indices().take_while(|(at, _)| *at < LONGEST_TAG) {
        match (quote, character) {
            (None, '>') => return Some(at),
            (None, '"' | '\'') => quote = Some(character),
            (Some(open), _) if open == character => quote = None,
            _ => {}
        }
    }
    None
}

/// The value of the attribute `name` within a tag's `inside`, where it has
/// one, quoted with `"` or `'`.
fn attribute(inside: &str, name: &str) -> Option<String> {
    let mut rest = inside;
    while let Some(at) = rest.find(name) {
        let before_ok = rest[..at]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace);
        let after = rest[at + name.len()..].trim_start();
        if before_ok && let Some(value) = after.strip_prefix('=') {
            let value = value.trim_start();
            let quote = value
                .chars()
                .next()
                .filter(|quote| matches!(quote, '"' | '\''))?;
            let value = &value[1..];
            return value.find(quote).map(|end| value[..end].to_owned());
        }
        rest = &rest[at + name.len()..];
    }
    None
}

/// An attribute's text reduced as a body is, with no tag of its own.
fn reduced_text(text: &str) -> String {
    reduced(&text.replace('<', "&lt;").replace('>', "&gt;"))
}

fn push_tag(out: &mut String, name: &str, closing: bool) {
    out.push('<');
    if closing {
        out.push('/');
    }
    out.push_str(name);
    out.push('>');
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{bounded, reduced};

    #[test]
    fn bold_italic_and_underline_stay() {
        assert_eq!(
            reduced("<b>Bold</b> <i>it</i> <u>under</u>"),
            "<b>Bold</b> <i>it</i> <u>under</u>"
        );
        assert_eq!(reduced("<B>shout</B>"), "<b>shout</b>");
    }

    #[test]
    fn a_link_keeps_its_text_and_an_image_its_alt_text() {
        assert_eq!(
            reduced("see <a href=\"https://example.org\">the page</a>"),
            "see the page"
        );
        assert_eq!(reduced("<img src=\"x.png\" alt=\"a cat\"/>!"), "a cat!");
        assert_eq!(reduced("<img alt='<b>&'>"), "&lt;b&gt;&amp;");
        assert_eq!(reduced("<img src=\"x.png\">"), "");
        // An attribute whose name ends another's is not it, and one without
        // a quote is none.
        assert_eq!(reduced("<img data-alt=\"no\" alt=\"yes\">"), "yes");
        assert_eq!(reduced("<img alt=bare>"), "");
        // A quote left open makes no tag: it is text.
        assert_eq!(reduced("<img alt=\"open>"), "&lt;img alt=\"open&gt;");
    }

    #[test]
    fn other_tags_go_and_their_text_stays() {
        assert_eq!(
            reduced("<span color='red'>red</span><script>x</script>"),
            "redx"
        );
        assert_eq!(reduced("</i>stray"), "stray");
    }

    #[test]
    fn what_is_left_open_is_closed_and_crossings_are_mended() {
        assert_eq!(reduced("<b>open"), "<b>open</b>");
        assert_eq!(reduced("<b>a<i>b</b>c</i>"), "<b>a<i>b</i></b><i>c</i>");
    }

    #[test]
    fn a_tag_open_already_is_not_opened_again() {
        assert_eq!(reduced("<b><b>x</b>y</b>z"), "<b>xy</b>z");
        // Its closing tag counted, through a crossing mended.
        assert_eq!(
            reduced("<b><i><i>x</b>y</i></i>z"),
            "<b><i>x</i></b><i>y</i>z"
        );
    }

    #[test]
    fn crossings_cost_a_body_s_length_not_its_square() {
        // Each `</b>` closes and reopens what was opened inside it: with
        // every tag opened again, 65,000 bytes wrote 262 MB.
        let body = format!(
            "{}{}{}",
            "<b><u>".repeat(5000),
            "<i>".repeat(5000),
            "</b>".repeat(5000)
        );
        let out = reduced(&body);
        assert!(out.len() <= 5 * body.len() + 12, "{} bytes", out.len());
        assert_eq!(out, "<b><u><i></i></u></b><u><i></i></u>");
    }

    #[test]
    fn text_that_looks_like_markup_is_escaped() {
        assert_eq!(reduced("1 < 2 > 0"), "1 &lt; 2 &gt; 0");
        assert_eq!(
            reduced(&format!("<{}>", "x".repeat(300))),
            format!("&lt;{}&gt;", "x".repeat(300))
        );
        assert_eq!(
            reduced("a & b &amp; &lt; &#233; &#x41; &bogus; &#0; &#xZZ;"),
            "a &amp; b &amp; &lt; &#233; &#x41; &amp;bogus; &amp;#0; &amp;#xZZ;"
        );
        assert_eq!(reduced("&#9;&#10;"), "&#9;&#10;");
    }

    #[test]
    fn the_oracle_refuses_what_is_not_well_formed() {
        for broken in [
            "a > b", "a &amp", "&a<b;", "</b>", "<b>", "<x>a</x>", "<b>a</i>",
        ] {
            assert!(!well_formed(broken), "{broken}");
        }
        assert!(well_formed("<b><i>a</i></b> &amp; &#233;"));
    }

    /// Whether `markup` is well formed: tags of the three kept alone,
    /// closed in order, every `&` a kept entity, no `>` outside a tag.
    fn well_formed(markup: &str) -> bool {
        let mut open = Vec::new();
        let mut rest = markup;
        while let Some(at) = rest.find(['<', '&', '>']) {
            rest = &rest[at..];
            if rest.starts_with('>') {
                return false;
            }
            let Some(end) = rest.find(if rest.starts_with('<') { '>' } else { ';' }) else {
                return false;
            };
            let token = &rest[1..end];
            if rest.starts_with('&') {
                if token.contains(['<', '>', '&']) {
                    return false;
                }
            } else if let Some(name) = token.strip_prefix('/') {
                if open.pop() != Some(name.to_owned()) {
                    return false;
                }
            } else if ["b", "i", "u"].contains(&token) {
                open.push(token.to_owned());
            } else {
                return false;
            }
            rest = &rest[end + 1..];
        }
        open.is_empty()
    }

    #[test]
    fn a_long_body_is_cut_after_it_is_reduced_and_never_inside_an_entity() {
        // 4,096 bytes, each a 4-byte entity once reduced: 1,024 fit, and a
        // body bounded once is bounded already.
        let angles = bounded(&"<".repeat(4096), 4096);
        assert_eq!(angles, "&lt;".repeat(1024));
        assert_eq!(bounded(&angles, 4096), angles);
        // The bound falls three bytes into an entity: the entity goes whole.
        let ampersands = bounded(&format!("xxx{}", "&".repeat(4093)), 4096);
        assert_eq!(ampersands, format!("xxx{}", "&amp;".repeat(818)));
        assert_eq!(bounded(&ampersands, 4096), ampersands);
        // Never inside a character.
        assert_eq!(bounded("a\u{e9}", 2), "a");
    }

    #[test]
    fn a_cut_closes_what_it_leaves_open_within_the_bound() {
        assert_eq!(bounded("<b>x", 100), "<b>x</b>");
        assert_eq!(bounded("<b>abc</b>", 9), "<b>ab</b>");
        assert_eq!(bounded("<b>abc</b>", 6), "");
        // A tag closed before the cut leaves nothing to close.
        assert_eq!(bounded("<b>a</b>cd", 9), "<b>a</b>c");
        assert_eq!(bounded("<b><i>ab</i></b>", 15), "<b><i>a</i></b>");
        assert_eq!(bounded("<b><i>ab</i></b>", 13), "<b></b>");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn whatever_the_body_the_result_is_well_formed(body in "(<[/]?[biua]{0,3}( alt=\"[^\"]{0,5}\")?>|&[#a-z0-9]{0,5};?|[^<&]{0,4}|[<>&]){0,24}") {
            let out = reduced(&body);
            prop_assert!(well_formed(&out), "{body:?} -> {out:?}");
            // Five bytes for each at the most, and the tags left open.
            prop_assert!(out.len() <= 5 * body.len() + 12, "{body:?} -> {out:?}");
            // Reducing again changes nothing.
            prop_assert_eq!(reduced(&out), out.clone());
        }

        #[test]
        fn a_body_bounded_once_is_bounded_already(
            body in "(<[/]?[biu]>|&[#a-z0-9]{0,5};?|[^<&]{0,4}|[<>&]|\u{e9}){0,64}",
            bytes in 0_usize..160,
        ) {
            let out = bounded(&body, bytes);
            prop_assert!(out.len() <= bytes, "{body:?} -> {out:?}");
            prop_assert!(well_formed(&out), "{body:?} -> {out:?}");
            prop_assert_eq!(reduced(&out), out.clone());
            prop_assert_eq!(bounded(&out, bytes), out.clone());
            // What fits whole is not cut.
            let whole = reduced(&body);
            if whole.len() <= bytes {
                prop_assert_eq!(out, whole);
            }
        }
    }
}
