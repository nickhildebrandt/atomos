// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-document.c`; ported to Rust, the script
//! classifier handed in by the program.
//!
//! The title of a document that has no file yet: its first words (GNOME
//! Text Editor's `editor_document_dup_title`, `src/editor-document.c`),
//! and the name it is suggested to be saved as
//! (`_editor_document_suggest_filename`).
//!
//! Upstream reads the text from its start: a run of separators becomes one
//! space, the title ends at a paragraph's end (two line breaks), and it is
//! never longer than 100 characters, nor runs past a separator after its
//! twentieth. A separator is white space, or a character of the Common or
//! Latin script that is neither a letter nor a digit (punctuation, symbols).
//! Which script a character belongs to is the Unicode database's, which
//! GLib holds; the program hands the classification in, so that the model
//! keeps the rule and the program the table.

/// The most characters a title holds (upstream's `TITLE_MAX_LEN`).
pub const MOST: usize = 100;

/// The characters after which a separator ends the title
/// (`TITLE_LAST_WORD_POS`).
pub(crate) const LAST_WORD: usize = 20;

/// The title of a text that begins with `characters`, of which only the
/// first [`MOST`] and the separators between them are read; `separator`
/// says which characters part words. `None` where the text has no word.
#[must_use]
pub fn of_text<I, S>(characters: I, separator: S) -> Option<String>
where
    I: IntoIterator<Item = char>,
    S: Fn(char) -> bool,
{
    let mut title = String::new();
    let mut count = 0_usize;
    let mut characters = characters.into_iter().peekable();
    while let Some(character) = characters.next() {
        if count >= MOST {
            break;
        }
        // Two line breaks end a paragraph, and the title with it.
        if character == '\n' && !title.is_empty() && characters.peek() == Some(&'\n') {
            break;
        }
        if separator(character) {
            if count > LAST_WORD {
                break;
            }
            if !title.is_empty() && !title.ends_with(' ') {
                count += 1;
                title.push(' ');
            }
        } else {
            count += 1;
            title.push(character);
        }
    }
    if title.ends_with(' ') {
        title.pop();
    }
    (!title.is_empty()).then_some(title)
}

/// The name a document is suggested to be saved as: its language's own
/// name where it has one (`Makefile`), else its title with the language's
/// suffix, `.txt` for none, unless the title already ends in it.
#[must_use]
pub fn file_name(
    title: &str,
    suggested_name: Option<&str>,
    suggested_suffix: Option<&str>,
) -> String {
    if let Some(name) = suggested_name {
        return name.to_owned();
    }
    let suffix = suggested_suffix.unwrap_or(".txt");
    // Upstream compares the title's last dot onwards with the suffix.
    if title.rfind('.').is_some_and(|dot| &title[dot..] == suffix) {
        title.to_owned()
    } else {
        format!("{title}{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use super::{file_name, of_text};

    /// White space and ASCII punctuation, as the Common and Latin scripts'
    /// non-alphanumeric characters are for these texts.
    fn separator(character: char) -> bool {
        character.is_whitespace() || character.is_ascii_punctuation()
    }

    #[test]
    fn the_first_words_are_the_title() {
        assert_eq!(
            of_text("# Shopping list\n- milk".chars(), separator).as_deref(),
            Some("Shopping list milk")
        );
        assert_eq!(
            of_text("  hello,   world!  ".chars(), separator).as_deref(),
            Some("hello world")
        );
    }

    #[test]
    fn a_paragraph_s_end_ends_the_title() {
        assert_eq!(
            of_text("Notes\n\nBody text".chars(), separator).as_deref(),
            Some("Notes")
        );
        // Two line breaks before any word end nothing.
        assert_eq!(
            of_text("\n\nNotes".chars(), separator).as_deref(),
            Some("Notes")
        );
    }

    #[test]
    fn a_long_text_is_cut_after_its_twentieth_character_at_a_separator() {
        let title = of_text(
            "abcdefghij abcdefghij abcdefghij abcdefghij".chars(),
            separator,
        );
        assert_eq!(title.as_deref(), Some("abcdefghij abcdefghij"));
        let word = "x".repeat(150);
        assert_eq!(
            of_text(word.chars(), separator).map(|title| title.len()),
            Some(100)
        );
    }

    #[test]
    fn a_text_without_a_word_has_no_title() {
        assert_eq!(of_text("".chars(), separator), None);
        assert_eq!(of_text(" \n\t...".chars(), separator), None);
    }

    #[test]
    fn the_suggested_name_takes_the_language_s_suffix() {
        assert_eq!(file_name("notes", None, None), "notes.txt");
        assert_eq!(file_name("main", None, Some(".rs")), "main.rs");
        assert_eq!(file_name("main.rs", None, Some(".rs")), "main.rs");
        assert_eq!(file_name("notes.md", None, None), "notes.md.txt");
        assert_eq!(
            file_name("build", Some("Makefile"), Some(".mk")),
            "Makefile"
        );
    }
}
