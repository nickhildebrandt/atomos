// SPDX-License-Identifier: Apache-2.0

//! An app's template, made from its sources as `xgettext` would make it: a
//! message keeps the place of its first occurrence and the notes of the
//! first occurrence that has any.

use std::path::Path;

use atomos_desktop_kit::label::Label;
use atomos_gettext::{Catalogue, Entry, Message};

use super::xml::{self, Element};
use super::{Error, named, note_lines, unreadable};

/// The metainfo elements that are a message wherever they are, but under an
/// element marked `translate="no"`.
const METAINFO_ELEMENTS: [&str; 5] = ["name", "summary", "caption", "keyword", "developer_name"];

/// The metainfo elements that are a message inside a `description`.
const METAINFO_DESCRIPTION_ELEMENTS: [&str; 2] = ["p", "li"];

/// The header line `xgettext` adds to a template that has a plural message.
const PLURAL_FORMS: &str = "Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\n";

/// The template of a translation domain, as its sources are gathered in the
/// order the app lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    /// The translation domain, which names the template's file.
    domain: String,
    /// Each message once, at its first occurrence.
    entries: Vec<Entry>,
    /// The context and identifier of every message that is a command's
    /// label (R23.6): an interface definition's menu entry, command label or
    /// dialog response, the kit's labels and those given as [`Label`]s.
    commands: Vec<(Option<String>, String)>,
    /// Whether the kit's messages are among them: an app's on the kit.
    kits: bool,
    /// The program's own messages added, each with its source: none of
    /// them is one of the kit's, in an app on the kit.
    programs: Vec<(String, Message)>,
}

impl Template {
    /// The template of `domain`, with no message yet.
    #[must_use]
    pub fn new(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            entries: Vec::new(),
            commands: Vec::new(),
            kits: false,
            programs: Vec::new(),
        }
    }

    /// The translation domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The template as a catalogue: its header, as `xgettext` writes one
    /// without dates -- with the `Plural-Forms` line it adds where a message
    /// has a plural -- then its messages, each untranslated.
    #[must_use]
    pub fn catalogue(&self) -> Catalogue {
        let mut header = format!(
            "Project-Id-Version: {}\n\
             MIME-Version: 1.0\n\
             Content-Type: text/plain; charset=UTF-8\n\
             Content-Transfer-Encoding: 8bit\n",
            self.domain
        );
        if self.entries.iter().any(|entry| entry.plural.is_some()) {
            header.push_str(PLURAL_FORMS);
        }
        let mut entries = vec![Entry {
            translations: vec![header],
            ..Entry::default()
        }];
        entries.extend(self.entries.iter().cloned());
        Catalogue { entries }
    }

    /// Adds `messages`, a program's own, each with the note `note` gives
    /// it, a line of the template's for each line of the note; `origin`
    /// names them where one is refused.
    ///
    /// # Errors
    ///
    /// When a message is empty, said with another plural before, or, in a
    /// template with the kit's messages, one of them written again.
    pub fn messages(
        &mut self,
        origin: &str,
        messages: impl IntoIterator<Item = Message>,
        note: impl Fn(Message) -> Option<&'static str>,
    ) -> Result<&mut Self, Error> {
        let messages: Vec<Message> = messages.into_iter().collect();
        self.programs
            .extend(messages.iter().map(|message| (origin.to_owned(), *message)));
        self.kits_once()?;
        self.listed(origin, messages, note)
    }

    /// Refuses a program's message that is one of the kit's, where the
    /// template has the kit's: the kit's is the one written definition
    /// (CONTRIBUTING's Q-339), so that every app says it alike.
    fn kits_once(&self) -> Result<(), Error> {
        let again = self.programs.iter().find(|(_, message)| {
            self.kits
                && atomos_desktop_kit::translation::MESSAGES.iter().any(|kit| {
                    kit.context == message.context && kit.identifier == message.identifier
                })
        });
        match again {
            Some((origin, message)) => Err(Error::Kits {
                origin: origin.clone(),
                message: named(message.context, message.identifier),
            }),
            None => Ok(()),
        }
    }

    /// Adds `messages`, each with the note `note` gives it; `origin` names
    /// them where one is refused.
    fn listed(
        &mut self,
        origin: &str,
        messages: impl IntoIterator<Item = Message>,
        note: impl Fn(Message) -> Option<&'static str>,
    ) -> Result<&mut Self, Error> {
        for message in messages {
            self.add(
                origin,
                message.context,
                message.identifier,
                message.plural,
                note(message).map_or_default(note_lines),
            )?;
        }
        Ok(self)
    }

    /// Adds the kit's messages, [`atomos_desktop_kit::translation::MESSAGES`],
    /// with their notes, its [`atomos_desktop_kit::translation::LABELS`]
    /// marked as commands' labels.
    ///
    /// # Errors
    ///
    /// As [`Template::messages`].
    pub fn kit_messages(&mut self) -> Result<&mut Self, Error> {
        self.kits = true;
        self.kits_once()?;
        self.listed(
            "the kit's messages",
            atomos_desktop_kit::translation::MESSAGES,
            |message| atomos_desktop_kit::translation::note(&message),
        )
        .and_then(|template| {
            template.labels("the kit's labels", atomos_desktop_kit::translation::LABELS)
        })
    }

    /// Marks `labels` as commands' labels, whose translations end in no
    /// ellipsis ([`super::Catalogues::ellipsized_commands`]), each added
    /// where the template does not hold it yet; `origin` names them where
    /// one is refused.
    ///
    /// # Errors
    ///
    /// As [`Template::messages`].
    pub fn labels(
        &mut self,
        origin: &str,
        labels: impl IntoIterator<Item = Label>,
    ) -> Result<&mut Self, Error> {
        for label in labels {
            let message = label.message();
            self.add(
                origin,
                message.context,
                message.identifier,
                message.plural,
                Vec::new(),
            )?;
            self.command(message.context, message.identifier);
        }
        Ok(self)
    }

    /// The context and identifier of every message marked as a command's
    /// label.
    pub(crate) fn commands(&self) -> &[(Option<String>, String)] {
        &self.commands
    }

    /// Whether the message of `context` and `identifier` is a command's
    /// label.
    fn is_command(&self, context: Option<&str>, identifier: &str) -> bool {
        is_command(&self.commands, context, identifier)
    }

    /// Marks the message of `context` and `identifier` as a command's label.
    fn command(&mut self, context: Option<&str>, identifier: &str) {
        if !self.is_command(context, identifier) {
            self.commands
                .push((context.map(str::to_owned), identifier.to_owned()));
        }
    }

    /// Adds the messages of the interface definitions `directory/*.ui`, in
    /// the order of their names: each element marked `translatable="yes"`,
    /// in document order, its text exactly as GtkBuilder hands it to
    /// gettext, with its `context` and, besides the comment before it, its
    /// `comments`; a menu's entry, a command's label and a dialog's response
    /// marked as commands' labels ([`crate::label::declared`]).
    ///
    /// # Errors
    ///
    /// When a file cannot be read or is no XML, an element is marked
    /// translatable with a value neither `xgettext` nor GtkBuilder reads,
    /// a translatable element holds one, or a message is refused as
    /// [`Template::messages`] refuses one.
    pub fn interface_definitions(&mut self, directory: &Path) -> Result<&mut Self, Error> {
        for path in super::files(directory, "ui")? {
            let origin = path.display().to_string();
            for element in xml::elements(&path)? {
                match element.attribute("translatable") {
                    None | Some("no") => continue,
                    Some("yes") => {}
                    Some(other) => {
                        return Err(Error::Translatable {
                            path,
                            element: element.name.clone(),
                            value: other.to_owned(),
                        });
                    }
                }
                let mut notes = element.notes.clone();
                if let Some(comments) = element.attribute("comments") {
                    notes.extend(note_lines(comments));
                }
                let context = element.attribute("context").map(str::to_owned);
                let command = crate::label::command(&element).is_some();
                let text = whole(&path, element)?;
                self.add(&origin, context.as_deref(), &text, None, notes)?;
                if command {
                    self.command(context.as_deref(), &text);
                }
            }
        }
        Ok(self)
    }

    /// Adds the messages of the desktop entry, the metainfo and the settings
    /// schema of the app `identifier`, which are `directory/<identifier>`
    /// followed by `.desktop.in`, `.metainfo.xml.in` and `.gschema.xml`, in
    /// that order.
    ///
    /// # Errors
    ///
    /// As [`Template::desktop_entry`], [`Template::metainfo`] and
    /// [`Template::schema`].
    pub fn descriptions(&mut self, directory: &Path, identifier: &str) -> Result<&mut Self, Error> {
        self.desktop_entry(&directory.join(format!("{identifier}.desktop.in")))?
            .metainfo(&directory.join(format!("{identifier}.metainfo.xml.in")))?
            .schema(&directory.join(format!("{identifier}.gschema.xml")))
    }

    /// Adds the messages of the desktop entry `path`, read by the one reader
    /// of desktop entries (`atomos_desktop_entry::entry`, decision 0342):
    /// each key `xgettext` extracts -- `Name`, `GenericName`, `Comment` and
    /// `Keywords`, the keywords as one message, the list whole -- its value
    /// as the message `msgfmt --desktop` looks it up by, the comment lines
    /// just before it its notes.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or is no desktop entry the specification
    /// allows, or a message is refused as [`Template::messages`] refuses one.
    pub fn desktop_entry(&mut self, path: &Path) -> Result<&mut Self, Error> {
        let origin = path.display().to_string();
        let text = std::fs::read_to_string(path).map_err(unreadable(path))?;
        let entry = atomos_desktop_entry::entry::read(&text).map_err(|source| Error::Entry {
            path: path.to_owned(),
            source,
        })?;
        for message in entry.messages() {
            let comments = entry.key_file().comments_above(message.line);
            let notes = comments.into_iter().flat_map(note_lines).collect();
            self.add(&origin, None, &message.text, None, notes)?;
        }
        Ok(self)
    }

    /// Adds the messages of the metainfo `path`, as AppStream's rules for
    /// `xgettext` find them: its name, summary, captions, keywords and
    /// developer's name, and the paragraphs and items of its descriptions,
    /// their whitespace collapsed, what is marked `translate="no"` left
    /// out.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or is no XML, a message holds markup,
    /// or a message is refused as [`Template::messages`] refuses one.
    pub fn metainfo(&mut self, path: &Path) -> Result<&mut Self, Error> {
        let origin = path.display().to_string();
        for element in xml::elements(path)? {
            let taken = METAINFO_ELEMENTS.iter().any(|name| element.is(name))
                || (METAINFO_DESCRIPTION_ELEMENTS
                    .iter()
                    .any(|name| element.is(name))
                    && element.within("description"));
            if !taken || element.untranslatable {
                continue;
            }
            let notes = element.notes.clone();
            let text = collapsed(&whole(path, element)?);
            self.add(&origin, None, &text, None, notes)?;
        }
        Ok(self)
    }

    /// Adds the messages of the settings schema `path`: each key's summary
    /// and description, with its `context`, whitespace collapsed.
    ///
    /// # Errors
    ///
    /// When the file cannot be read or is no XML, a default is marked
    /// translated (`l10n`), which the template does not take, or a message
    /// is refused as [`Template::messages`] refuses one.
    pub fn schema(&mut self, path: &Path) -> Result<&mut Self, Error> {
        let origin = path.display().to_string();
        for element in xml::elements(path)? {
            if element.attribute("l10n").is_some() {
                return Err(Error::LocalisedDefault {
                    path: path.to_owned(),
                });
            }
            let taken =
                (element.is("summary") || element.is("description")) && element.in_parent("key");
            if !taken {
                continue;
            }
            let context = element.attribute("context").map(str::to_owned);
            let text = collapsed(&element.text);
            self.add(&origin, context.as_deref(), &text, None, element.notes)?;
        }
        Ok(self)
    }

    /// Adds a message where it first occurs; a later occurrence lends it
    /// its notes where it has none.
    fn add(
        &mut self,
        origin: &str,
        context: Option<&str>,
        identifier: &str,
        plural: Option<&str>,
        notes: Vec<String>,
    ) -> Result<(), Error> {
        if identifier.is_empty() {
            return Err(Error::Empty {
                origin: origin.to_owned(),
            });
        }
        let known = self
            .entries
            .iter_mut()
            .find(|entry| entry.context.as_deref() == context && entry.identifier == identifier);
        if let Some(known) = known {
            if known.plural.as_deref() != plural {
                return Err(Error::Plurals {
                    origin: origin.to_owned(),
                    message: named(context, identifier),
                });
            }
            if known.notes.is_empty() {
                known.notes = notes;
            }
            return Ok(());
        }
        let forms = if plural.is_some() { 2 } else { 1 };
        self.entries.push(Entry {
            context: context.map(str::to_owned),
            identifier: identifier.to_owned(),
            plural: plural.map(str::to_owned),
            translations: vec![String::new(); forms],
            fuzzy: false,
            notes,
        });
        Ok(())
    }
}

/// Whether `commands` holds the message of `context` and `identifier`.
pub(crate) fn is_command(
    commands: &[(Option<String>, String)],
    context: Option<&str>,
    identifier: &str,
) -> bool {
    commands
        .iter()
        .any(|(known, name)| known.as_deref() == context && name == identifier)
}

/// The text of an element that is a message, which holds no element.
fn whole(path: &Path, element: Element) -> Result<String, Error> {
    if element.nested {
        return Err(Error::Nested {
            path: path.to_owned(),
            element: element.name,
        });
    }
    Ok(element.text)
}

/// Text with its runs of XML whitespace collapsed to one space and trimmed,
/// as `xgettext` normalises an ITS rule's text.
fn collapsed(text: &str) -> String {
    text.split([' ', '\t', '\n', '\r'])
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_gettext::{Entry, Message};
    use tempfile::TempDir;

    use super::Template;
    use crate::translations::{Error, note_lines};

    /// A directory of the test's own, with `files` written in it.
    fn directory(files: &[(&str, &str)]) -> TempDir {
        let directory =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (name, text) in files {
            let path = directory.path().join(name);
            std::fs::write(&path, text).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
        }
        directory
    }

    /// The template's messages, each as its context, identifier and notes.
    fn messages(template: &Template) -> Vec<(Option<String>, String, Vec<String>)> {
        template
            .catalogue()
            .entries
            .into_iter()
            .skip(1)
            .map(|entry| (entry.context, entry.identifier, entry.notes))
            .collect()
    }

    fn message(
        context: Option<&str>,
        identifier: &str,
        notes: &[&str],
    ) -> (Option<String>, String, Vec<String>) {
        (
            context.map(str::to_owned),
            identifier.to_owned(),
            notes.iter().map(|note| (*note).to_owned()).collect(),
        )
    }

    fn failed<T: std::fmt::Debug>(result: Result<T, Error>) -> Error {
        match result {
            Ok(made) => panic!("made {made:?}"),
            Err(error) => error,
        }
    }

    #[test]
    fn the_header_is_xgettext_s_without_dates_with_plural_forms_where_a_message_has_a_plural() {
        let mut template = Template::new("atomos-example");
        assert_eq!(template.domain(), "atomos-example");
        let header = |template: &Template| template.catalogue().entries[0].translations.clone();
        assert_eq!(
            header(&template),
            ["Project-Id-Version: atomos-example\nMIME-Version: 1.0\n\
              Content-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n"]
        );
        let counted = Message {
            context: None,
            identifier: "%d file",
            plural: Some("%d files"),
        };
        let made = template
            .messages("counted", [counted], |_| None)
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert!(
            header(&template)[0].ends_with("Plural-Forms: nplurals=INTEGER; plural=EXPRESSION;\n"),
            "{:?}",
            header(&template)
        );
        let catalogue = template.catalogue();
        assert_eq!(
            catalogue.entries[1],
            Entry {
                identifier: "%d file".to_owned(),
                plural: Some("%d files".to_owned()),
                translations: vec![String::new(), String::new()],
                ..Entry::default()
            }
        );
    }

    #[test]
    fn a_message_keeps_its_first_place_and_the_first_notes_it_is_given_a_line_each() {
        let open = Message::new("Open");
        let save = Message::new("Save");
        let mut template = Template::new("atomos-example");
        let made = template
            .messages("first", [open], |_| None)
            .and_then(|template| {
                template.messages("second", [save, open], |message| {
                    (message == open).then_some("  Opens a file.\n\n  A verb.  ")
                })
            })
            .and_then(|template| template.messages("third", [open], |_| Some("Another note.")))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Open", &["Opens a file.", "A verb."]),
                message(None, "Save", &[]),
            ]
        );
    }

    #[test]
    fn an_empty_message_and_one_said_with_two_plurals_are_refused() {
        let mut template = Template::new("atomos-example");
        let empty = failed(
            template
                .messages("the sources", [Message::new("")], |_| None)
                .map(|_| ()),
        );
        assert_eq!(
            empty.to_string(),
            "the sources: an empty message is the catalogue's header, and gettext gives the header for it"
        );
        let singular = Message::new("%d file");
        let plural = Message {
            plural: Some("%d files"),
            ..singular
        };
        let twice = failed(
            template
                .messages("the sources", [singular, plural], |_| None)
                .map(|_| ()),
        );
        assert_eq!(
            twice.to_string(),
            "the sources: \"%d file\" is said with two plurals"
        );
    }

    #[test]
    fn a_program_s_message_that_is_the_kit_s_is_refused_beside_the_kit_s() {
        let written = [
            Message::new("Save"),
            atomos_desktop_kit::translation::NO_RESULTS,
        ];
        let said = "the program's messages: \"No Results Found\" is the kit's message, written again: use atomos_desktop_kit::translation's";
        // The kit's first, then the program's.
        let mut template = Template::new("atomos-example");
        let kits = template.kit_messages().map(|_| ());
        assert!(kits.is_ok(), "{kits:?}");
        let again = failed(
            template
                .messages("the program's messages", written, |_| None)
                .map(|_| ()),
        );
        assert_eq!(again.to_string(), said);
        // The program's first, then the kit's.
        let mut template = Template::new("atomos-example");
        let program = template
            .messages("the program's messages", written, |_| None)
            .map(|_| ());
        assert!(program.is_ok(), "{program:?}");
        let again = failed(template.kit_messages().map(|_| ()));
        assert_eq!(again.to_string(), said);
        // Without the kit's -- a program not on the kit -- the message is
        // the program's own.
        let mut template = Template::new("atomos-example");
        let alone = template
            .messages("the program's messages", written, |_| None)
            .map(|_| ());
        assert!(alone.is_ok(), "{alone:?}");
    }

    #[test]
    fn the_kit_s_messages_come_with_their_notes() {
        let mut template = Template::new("atomos-example");
        let made = template.kit_messages().map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        let found = messages(&template);
        assert_eq!(found.len(), atomos_desktop_kit::translation::MESSAGES.len());
        for (kit, (context, identifier, notes)) in
            atomos_desktop_kit::translation::MESSAGES.iter().zip(&found)
        {
            assert_eq!(kit.context, context.as_deref());
            assert_eq!(kit.identifier, identifier);
            let note = atomos_desktop_kit::translation::note(kit);
            assert_eq!(*notes, note.map_or_default(note_lines), "{identifier}");
        }
    }

    #[test]
    fn interface_definitions_give_their_translatable_elements_in_the_order_of_their_names() {
        let ui = directory(&[
            (
                "b.ui",
                "<interface><!-- Second file. --><property name=\"label\" translatable=\"yes\" \
                 context=\"menu\" comments=\"A menu item.\">_Quit</property></interface>",
            ),
            (
                "a.ui",
                "<interface><property name=\"title\" translatable=\"yes\">Files &amp; Folders</property>\
                 <property name=\"icon\" translatable=\"no\">x</property><property name=\"id\">y</property>\
                 </interface>",
            ),
            ("notes.txt", "not an interface definition"),
        ]);
        let mut template = Template::new("atomos-example");
        let made = template.interface_definitions(ui.path()).map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Files & Folders", &[]),
                message(Some("menu"), "_Quit", &["Second file.", "A menu item."]),
            ]
        );
    }

    #[test]
    fn an_interface_definition_s_translatable_markup_and_unknown_values_are_refused() {
        let maybe = directory(&[(
            "a.ui",
            "<interface><property translatable=\"maybe\">x</property></interface>",
        )]);
        let error = failed(
            Template::new("x")
                .interface_definitions(maybe.path())
                .map(|_| ()),
        );
        assert!(
            matches!(&error, Error::Translatable { element, value, .. } if element == "property" && value == "maybe"),
            "{}",
            atomos_error::said(&error)
        );
        let nested = directory(&[(
            "a.ui",
            "<interface><property translatable=\"yes\">x<b/></property></interface>",
        )]);
        let error = failed(
            Template::new("x")
                .interface_definitions(nested.path())
                .map(|_| ()),
        );
        assert!(
            matches!(&error, Error::Nested { element, .. } if element == "property"),
            "{}",
            atomos_error::said(&error)
        );
        let broken = directory(&[("a.ui", "<interface>")]);
        let error = failed(
            Template::new("x")
                .interface_definitions(broken.path())
                .map(|_| ()),
        );
        assert!(
            matches!(&error, Error::Markup { .. }),
            "{}",
            atomos_error::said(&error)
        );
        let absent = failed(
            Template::new("x")
                .interface_definitions(Path::new("/nonexistent/ui"))
                .map(|_| ()),
        );
        assert!(matches!(&absent, Error::Unreadable { .. }), "{absent:?}");
    }

    #[test]
    fn a_desktop_entry_gives_the_keys_xgettext_extracts_with_the_comments_before_them() {
        let data = directory(&[
            ("broken.desktop", "[Desktop Entry]\nnot a key line\n"),
            (
                "entry.desktop",
                "[Desktop Entry]\n# The app's name.\n#   Keep it short.\nName=Files\n\
             Type=Application\n# Not a note of Comment.\nExec=files\nComment= Browse\\sfiles \n\
             Keywords=folder;manager\\;tool;\nIcon=files\nActions=new;\n\n# A window.\n\n\
             [Desktop Action new]\n# Opens one.\nName=New Window\nExec=files --new\n",
            ),
        ]);
        let mut template = Template::new("x");
        let made = template
            .desktop_entry(&data.path().join("entry.desktop"))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Files", &["The app's name.", "Keep it short."]),
                // Blanks before a value are no part of it, after it they
                // are, as msgfmt looks the message up.
                message(None, "Browse files ", &[]),
                message(None, "folder;manager\\;tool;", &[]),
                message(None, "New Window", &["Opens one."]),
            ]
        );
        let refused = failed(
            Template::new("x")
                .desktop_entry(&data.path().join("broken.desktop"))
                .map(|_| ()),
        );
        assert!(matches!(&refused, Error::Entry { .. }), "{refused:?}");
        let absent = failed(
            template
                .desktop_entry(Path::new("/nonexistent.desktop"))
                .map(|_| ()),
        );
        assert!(matches!(&absent, Error::Unreadable { .. }), "{absent:?}");
    }

    #[test]
    fn a_metainfo_gives_its_names_and_descriptions_collapsed_without_what_is_not_translated() {
        let data = directory(&[(
            "app.metainfo.xml",
            "<component><id>x</id><name>Files</name><summary>Browse\n   files</summary>\
             <p>Outside a description.</p><description><!-- A paragraph. --><p>One\tparagraph.</p>\
             <ul><li>An item</li><li translate=\"no\">GNOME</li></ul></description>\
             <keywords translate=\"no\"><keyword>files</keyword></keywords>\
             <screenshots><screenshot><caption>The window</caption></screenshot></screenshots>\
             <developer_name>atomos</developer_name></component>",
        )]);
        let mut template = Template::new("x");
        let made = template
            .metainfo(&data.path().join("app.metainfo.xml"))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Files", &[]),
                message(None, "Browse files", &[]),
                message(None, "One paragraph.", &["A paragraph."]),
                message(None, "An item", &[]),
                message(None, "The window", &[]),
                message(None, "atomos", &[]),
            ]
        );
        let markup = directory(&[("m.xml", "<component><name>A <em>b</em></name></component>")]);
        let error = failed(template.metainfo(&markup.path().join("m.xml")).map(|_| ()));
        assert!(
            matches!(&error, Error::Nested { element, .. } if element == "name"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_settings_schema_gives_each_key_s_summary_and_description() {
        let data = directory(&[(
            "app.gschema.xml",
            "<schemalist><schema id=\"x\"><summary>Not a key's</summary>\
             <key name=\"a\" type=\"b\"><default>true</default>\
             <!-- The summary. --><summary context=\"setting\">Show\n  hidden</summary>\
             <description>Whether hidden files are shown.</description></key></schema></schemalist>",
        )]);
        let mut template = Template::new("x");
        let made = template
            .schema(&data.path().join("app.gschema.xml"))
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(Some("setting"), "Show hidden", &["The summary."]),
                message(None, "Whether hidden files are shown.", &[]),
            ]
        );
        let localised = directory(&[(
            "l.xml",
            "<schemalist><schema id=\"x\"><key name=\"a\" type=\"s\"><default l10n=\"messages\">'a'</default></key></schema></schemalist>",
        )]);
        let error = failed(template.schema(&localised.path().join("l.xml")).map(|_| ()));
        assert!(
            matches!(&error, Error::LocalisedDefault { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn an_app_s_descriptions_are_its_desktop_entry_metainfo_and_schema_in_that_order() {
        let data = directory(&[
            (
                "de.example.App.desktop.in",
                "[Desktop Entry]\nType=Application\nName=Entry\nExec=app\n",
            ),
            (
                "de.example.App.metainfo.xml.in",
                "<component><name>Metainfo</name></component>",
            ),
            (
                "de.example.App.gschema.xml",
                "<schemalist><schema><key><summary>Schema</summary></key></schema></schemalist>",
            ),
        ]);
        let mut template = Template::new("x");
        let made = template
            .descriptions(data.path(), "de.example.App")
            .map(|_| ());
        assert!(made.is_ok(), "{made:?}");
        assert_eq!(
            messages(&template),
            [
                message(None, "Entry", &[]),
                message(None, "Metainfo", &[]),
                message(None, "Schema", &[]),
            ]
        );
    }
}
