// SPDX-License-Identifier: Apache-2.0

//! The one layout of a recovery code, whatever shows it: a terminal's
//! secret output, the dialog's forms, Setup's screen, and the blank sheet
//! a person writes the words onto.
//!
//! A [`Presentation`] says, in this order: the kind's title for its name
//! (review P35), the language of the words by its English name (P36, as
//! decision 0413 has the command line English throughout), the 27 words
//! in nine rows of three, each with its position, and the kind's notice
//! that nobody will ask for them (A15, N15). Where the words are
//! not to be seen -- hidden after a minute without input, or not there at
//! all on a blank sheet -- the rows keep their places and numbers, so that
//! the paper and the screen always look alike. The renderers differ in
//! their medium alone; none lays a code out by itself.
//!
//! The texts are English (CONTRIBUTING §1): a renderer that shows German
//! takes them from its own message catalogue, by the English as its key.

use atomos_secret::SecretString;

use crate::check::WORDS;
use crate::code::Symbols;
use crate::kind::{Kind, KindName, Print, Unprinted};
use crate::words::Language;

/// How many words a row has.
pub const ROW: usize = 3;

/// How many rows a code has.
pub const ROWS: usize = WORDS / ROW;

/// The column a word is written in: eight letters, the longest, and a
/// space.
const CELL: usize = 9;

/// A code laid out: what every renderer shows.
#[derive(Debug)]
pub struct Presentation {
    kind: KindName,
    title: String,
    language: Language,
    words: Words,
}

/// The words of a presentation.
#[derive(Debug)]
enum Words {
    /// Seen.
    Shown(Symbols),
    /// There, and not to be seen now.
    Hidden,
    /// Not there: a blank sheet's boxes.
    Blank,
}

/// What a row's box holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell {
    /// The word.
    Word(&'static str),
    /// A word that is there, hidden.
    Hidden,
    /// An empty box to write a word into.
    Blank,
}

impl Presentation {
    /// The code of `kind` whose words are `symbols`, in `language`, for
    /// `name`.
    pub(crate) fn shown(kind: KindName, name: &str, language: Language, symbols: Symbols) -> Self {
        Self::of(kind, name, language, Words::Shown(symbols))
    }

    /// A code of `kind` for `name`, its words there and hidden.
    pub(crate) fn hidden(kind: KindName, name: &str, language: Language) -> Self {
        Self::of(kind, name, language, Words::Hidden)
    }

    /// The blank sheet of the kind `K` for `name`, in `language`: the
    /// title, the language, the 27 numbered boxes and the notice, and no
    /// secret -- what any printer may print, the words then written in by
    /// hand.
    ///
    /// # Errors
    ///
    /// [`Unprinted`], for a kind that reaches paper no such way.
    pub fn blank_sheet<K: Kind>(name: &str, language: Language) -> Result<Self, Unprinted> {
        K::prints(Print::BlankSheet)?;
        Ok(Self::of(K::NAME, name, language, Words::Blank))
    }

    fn of(kind: KindName, name: &str, language: Language, words: Words) -> Self {
        Self {
            kind,
            title: kind.title(name),
            language,
            words,
        }
    }

    /// The title, the kind's for its name.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }

    /// The words' language by its English name: `Words: English`.
    #[must_use]
    pub fn language(&self) -> String {
        format!("Words: {}", self.language)
    }

    /// The kind's notice: nobody will ask for these words.
    #[must_use]
    pub fn notice(&self) -> &'static str {
        self.kind.notice()
    }

    /// Whether the words are seen.
    #[must_use]
    pub fn is_shown(&self) -> bool {
        matches!(self.words, Words::Shown(_))
    }

    /// The nine rows, each of three boxes with their positions, from one.
    #[must_use]
    pub fn rows(&self) -> [[(usize, Cell); ROW]; ROWS] {
        std::array::from_fn(|row| {
            std::array::from_fn(|column| {
                let index = row * ROW + column;
                let cell = match &self.words {
                    Words::Shown(symbols) => {
                        Cell::Word(self.language.word_at(symbols.expose_secret()[index]))
                    }
                    Words::Hidden => Cell::Hidden,
                    Words::Blank => Cell::Blank,
                };
                (index + 1, cell)
            })
        })
    }

    /// The rows as text, one a line: each position right-aligned in two
    /// places, then its word in a column of nine -- what a terminal shows,
    /// a file holds and a person types back, the numbers being read past.
    ///
    /// The text is written into one string of the size it needs, so that
    /// no copy of the words is left behind by a string grown or joined.
    #[must_use]
    pub fn rows_text(&self) -> SecretString {
        // A cell: two places of its position, a space, its word's column
        // and the space before the next.
        let mut text = String::with_capacity(ROWS * ROW * (2 + 1 + CELL + 1) + ROWS);
        for row in self.rows() {
            for (column, (position, cell)) in row.iter().enumerate() {
                let word = match cell {
                    Cell::Word(word) => word,
                    Cell::Hidden => "*********",
                    Cell::Blank => "_________",
                };
                if *position < 10 {
                    text.push(' ');
                }
                text.push_str(&position.to_string());
                text.push(' ');
                text.push_str(word);
                if column + 1 < ROW {
                    let padding = CELL.saturating_sub(word.len()) + 1;
                    text.extend(std::iter::repeat_n(' ', padding));
                }
            }
            text.push('\n');
        }
        SecretString::from(text)
    }

    /// The whole presentation as text: the title, the language, the rows
    /// and the notice, one a line -- the plain form of a terminal and of a
    /// sheet.
    #[must_use]
    pub fn text(&self) -> SecretString {
        let rows = self.rows_text();
        let language = self.language();
        let notice = self.notice();
        let mut text = String::with_capacity(
            self.title.len() + language.len() + rows.expose_secret().len() + notice.len() + 3,
        );
        for part in [self.title.as_str(), "\n", &language, "\n"] {
            text.push_str(part);
        }
        text.push_str(rows.expose_secret());
        text.push_str(notice);
        text.push('\n');
        SecretString::from(text)
    }
}

#[cfg(test)]
mod tests {
    use super::{Cell, Presentation};
    use crate::code::tests::code_of;
    use crate::kind::{KindName, ProjectRecoveryKey};
    use crate::words::Language;

    #[test]
    fn a_blank_sheet_has_the_layout_of_a_code_and_no_word() {
        let sheet =
            Presentation::blank_sheet::<crate::PersonalRecoveryCode>("anna", Language::German)
                .expect("every kind has its blank sheet");
        assert!(!sheet.is_shown());
        assert_eq!(
            sheet.text().expose_secret(),
            "YOUR PASSWORDS AND KEYS: recovery code of anna\n\
             Words: German\n \
             1 _________  2 _________  3 _________\n \
             4 _________  5 _________  6 _________\n \
             7 _________  8 _________  9 _________\n\
             10 _________ 11 _________ 12 _________\n\
             13 _________ 14 _________ 15 _________\n\
             16 _________ 17 _________ 18 _________\n\
             19 _________ 20 _________ 21 _________\n\
             22 _________ 23 _________ 24 _________\n\
             25 _________ 26 _________ 27 _________\n\
             Nobody and no window will ask you for these words; to recover, you open Settings \
             yourself.\n"
        );
        assert_eq!(sheet.rows()[8][2], (27, Cell::Blank));
    }

    #[test]
    fn a_code_shown_has_its_words_in_rows_of_three_and_hidden_keeps_their_places() {
        let code = code_of::<ProjectRecoveryKey>([0; 32]);
        let shown = Presentation::shown(
            KindName::ProjectRecoveryKey,
            "office",
            Language::English,
            code.symbols(Language::English),
        );
        assert!(shown.is_shown());
        assert_eq!(
            shown.title(),
            "PROJECT RECOVERY KEY: opens office's machines and backups"
        );
        assert_eq!(shown.language(), "Words: English");
        // The kind's byte, 0x11, then naughts: the first word is 136, the
        // next 22 the list's first.
        let rows = shown.rows();
        assert_eq!(rows[0][0], (1, Cell::Word("baby")));
        assert_eq!(rows[0][1], (2, Cell::Word("abandon")));
        let text = shown.rows_text();
        assert!(
            text.expose_secret()
                .starts_with(" 1 baby       2 abandon    3 abandon\n"),
            "{}",
            text.expose_secret()
        );
        assert_eq!(text.expose_secret().lines().count(), 9);
        let hidden =
            Presentation::hidden(KindName::ProjectRecoveryKey, "office", Language::English);
        assert_eq!(hidden.rows()[4][1], (14, Cell::Hidden));
        assert!(hidden.text().expose_secret().contains("14 *********"));
        assert!(hidden.notice().contains("atomos admin add --recovery"));
    }
}
