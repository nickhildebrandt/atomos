// SPDX-License-Identifier: Apache-2.0

//! Every transcript of a page shown to its reader as the terminal showed
//! it (CONTRIBUTING §8 and §8a, decision 0087 as amended 2026-12-28): the
//! page's source keeps the notation its tests hold -- `? failed`, `[..]`,
//! `...` -- and the built page shows each ```` ```console ```` block, run
//! here or in stage 3 (`console,ignore`), as
//! `atomos_terminal_text::transcript::rendered` renders it. The blocks are
//! found by the one reader of the manual's blocks, mdBook's `CommonMark`
//! parser, so that a block indented in a list or fenced with tildes is the
//! block mdBook draws.

use std::ops::Range;

use mdbook_markdown::pulldown_cmark::{CodeBlockKind, Event, Tag, TagEnd};
use mdbook_markdown::{MarkdownOptions, new_cmark_parser};

/// The language a transcript's fence names, as the first word of its info
/// string: `console`, `console,ignore`.
const CONSOLE: &str = "console";

/// The page `content` with what every transcript holds rendered for its
/// reader; everything else as it is.
pub(super) fn rendered(content: &str) -> String {
    let mut page = String::with_capacity(content.len());
    let mut copied = 0;
    // The parts of the transcript being read: where each line of it stands
    // in the page, and what mdBook reads there, a list item's indentation
    // gone.
    let mut transcript: Option<Vec<(Range<usize>, String)>> = None;
    for (event, range) in new_cmark_parser(content, &MarkdownOptions::default()).into_offset_iter()
    {
        match event {
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info)))
                if info.split([',', ' ']).next() == Some(CONSOLE) =>
            {
                transcript = Some(Vec::new());
            }
            Event::Text(text) => {
                if let Some(parts) = transcript.as_mut() {
                    parts.push((range, text.into_string()));
                }
            }
            Event::End(TagEnd::CodeBlock) => {
                let Some(parts) = transcript.take() else {
                    continue;
                };
                let (Some((first, _)), Some((last, _))) = (parts.first(), parts.last()) else {
                    continue;
                };
                let (start, end) = (first.start, last.end);
                // What stands before the block's first written line on its
                // line -- a list item's indentation, a quotation's `>` --
                // stands before each of its lines; a blank line has none.
                let written = parts
                    .iter()
                    .find(|(_, text)| !text.trim().is_empty())
                    .map_or(start, |(range, _)| range.start);
                let prefix =
                    &content[content[..written].rfind('\n').map_or(0, |at| at + 1)..written];
                let text: String = parts.into_iter().map(|(_, text)| text).collect();
                page.push_str(&content[copied..start]);
                for (index, line) in atomos_terminal_text::transcript::rendered(&text)
                    .lines()
                    .enumerate()
                {
                    if index > 0 {
                        page.push_str(prefix);
                    }
                    page.push_str(line);
                    page.push('\n');
                }
                copied = end;
            }
            _ => {}
        }
    }
    page.push_str(&content[copied..]);
    page
}

#[cfg(test)]
mod tests {
    use super::rendered;

    /// Verifies: REQ-DOCS-271. Technique: partition (a transcript run
    /// here, one stage 3 runs, one indented in a list, one quoted; a block
    /// of another language). Oracle: specification (the rendering's rules
    /// as `atomos_terminal_text::transcript` documents them).
    #[test]
    fn every_transcript_of_a_page_is_shown_as_the_terminal_showed_it_and_nothing_else() {
        let page = "# A page\n\nText with `[..]`.\n\n```console\n$ atomos validate\n? failed\n\
                    \x20  [2/6] Check   failed after [..] s\nerror: refused\n```\n\n\
                    ```console,ignore\n$ atomos build\n...\n```\n\n\
                    1. A step:\n\n   ~~~console\n   $ atomos test x.img\n   ? 141\n   ~~~\n\n\
                    > ```console\n> $ atomos x\n> [..]\n> ```\n\n\
                    ```text\n? failed\n[..]\n```\n";
        assert_eq!(
            rendered(page),
            "# A page\n\nText with `[..]`.\n\n```console\n$ atomos validate\n\
             \x20  [2/6] Check   failed\nerror: refused\n```\n\n\
             ```console,ignore\n$ atomos build\n```\n\n\
             1. A step:\n\n   ~~~console\n   $ atomos test x.img\n   (exit status 141)\n   ~~~\n\n\
             > ```console\n> $ atomos x\n> \u{2026}\n> ```\n\n\
             ```text\n? failed\n[..]\n```\n"
        );
        assert_eq!(
            rendered("```console\n```\n"),
            "```console\n```\n",
            "an empty block"
        );
        assert_eq!(
            rendered("1. A step:\n\n   ~~~console\n\n   $ atomos x\n   ? 2\n   ~~~\n"),
            "1. A step:\n\n   ~~~console\n\n   $ atomos x\n   (exit status 2)\n   ~~~\n",
            "a block in a list whose first line is blank"
        );
        assert_eq!(
            rendered("```console\n\n```\n"),
            "```console\n\n```\n",
            "a block of a blank line"
        );
        assert_eq!(rendered("no block"), "no block");
    }
}
