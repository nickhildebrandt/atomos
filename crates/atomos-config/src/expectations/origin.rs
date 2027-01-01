// SPDX-License-Identifier: Apache-2.0

//! Where an expectation came from: the declaration a failure names, and
//! the one form it is said and read back in.

use super::of_a_project;
use crate::error::Location;
use crate::schema::Config;

/// Where an expectation came from, so a failure can name the declaration
/// rather than only the symptom (§6): the field, and where it was written,
/// by line and column -- every place a configuration's error names has
/// both, and so has every origin written, by the constructors, which take a
/// place whole or none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Origin {
    /// The field path as the user wrote it, e.g. `hostname`.
    pub(super) field: String,
    /// Where it was written, when it was written at all. A defaulted value
    /// has no place, and saying so is better than pointing at a line the
    /// user never typed.
    pub(super) at: Option<Location>,
    /// Whether that place is the project file's rather than the machine's
    /// own: a machine of a project takes its name, its domain, its clock and
    /// what is a network's own from there.
    pub(super) in_project: bool,
    /// The other declarations of the same file that decide the claim with
    /// it, each by its field and place: one claim where two lines decide one
    /// fact, rather than one claim per line that fails twice for one cause
    /// (Q-617). None beside a default, which is no file's.
    pub(super) also: Vec<(String, Location)>,
}

impl Origin {
    /// An expectation derived from a declared value, by its place in the
    /// file: its line and its column.
    #[must_use]
    pub fn placed<T>(field: &str, value: &atomos_yaml::Spanned<T>) -> Self {
        Self::at(field, crate::schema::at(value))
    }

    /// An expectation derived from a declaration written at `at`: what a
    /// value carries its place as once it is read -- an entry's, a
    /// reference's.
    #[must_use]
    pub fn at(field: &str, at: Location) -> Self {
        Self::written(field, Some(at))
    }

    /// An expectation derived from a default the user did not write.
    #[must_use]
    pub fn defaulted(field: &str) -> Self {
        Self::written(field, None)
    }

    /// An expectation derived from a declaration that is written when it has
    /// a place -- the first entry of a list, say -- and a default when it
    /// does not. A value atomos made rather than read has the place nought
    /// (`atomos_text_location::Location::UNKNOWN`), which no line of a file holds: a
    /// default too. Every constructor comes here, so no origin says line or
    /// column nought.
    ///
    /// `field` is a path of the schema's, written in atomos: never empty,
    /// and without a colon, a comma or a space, which would make its saying
    /// one [`FromStr`](std::str::FromStr) does not read back -- held over
    /// every claim of the reference project and the examples
    /// (tests/expectations/origins.rs).
    #[must_use]
    pub fn written(field: &str, at: Option<Location>) -> Self {
        Self {
            field: field.to_owned(),
            at: at.filter(|at| at.line > 0 && at.column > 0),
            in_project: false,
            also: Vec::new(),
        }
    }

    /// This origin, and `field` written at `value` in the same file deciding
    /// the claim with it -- where both were written: beside a default, or a
    /// value atomos made, at no place, there is no second line to name.
    #[must_use]
    pub fn and<T>(mut self, field: &str, value: &atomos_yaml::Spanned<T>) -> Self {
        let at = crate::schema::at(value);
        if self.at.is_some() && at.line > 0 && at.column > 0 {
            self.also.push((field.to_owned(), at));
        }
        self
    }

    /// The other declarations that decide the claim with it, each by its
    /// field and place.
    #[must_use]
    pub fn also(&self) -> &[(String, Location)] {
        &self.also
    }

    /// An expectation derived from a value a machine of a project takes from
    /// the project file, at its place there: its site's clock, a link, a
    /// backup target. Without a place, a default, which is no file's.
    #[must_use]
    pub fn in_the_project(field: &str, at: Option<Location>) -> Self {
        let written = Self::written(field, at);
        Self {
            in_project: written.at.is_some(),
            ..written
        }
    }

    /// The field path as the user wrote it, e.g. `hostname`.
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// Whether its place is the project file's rather than the machine's
    /// own.
    #[must_use]
    pub const fn in_project(&self) -> bool {
        self.in_project
    }

    /// The line it was written on, when it was written at all.
    #[must_use]
    pub fn line(&self) -> Option<u64> {
        self.at.map(|at| at.line)
    }

    /// Its line and column, when it was written at all.
    #[must_use]
    pub const fn place(&self) -> Option<Location> {
        self.at
    }

    /// Said as the field it is written as in the file its line is in: a
    /// machine of a project is assembled from two files, and a line number
    /// is a line of one of them -- by the field the project file writes,
    /// where it is the project's ([`Config::written_in_the_project`]);
    /// and a network's line in a machine of a project's own file by the
    /// field that file writes there, `network`, the project's network it is
    /// on (round 15), where a configuration of a single file writes the
    /// `name` of a network of its own; and `way_out` (Q-272), where it
    /// writes whether the internet is behind it. One way for a claim and an
    /// opening.
    pub fn attribute(&mut self, config: &Config) {
        if let Some(at) = self.at
            && let Some(written) = config.written_in_the_project(&self.field, at)
        {
            self.field = written;
            self.in_project = true;
        }
        if !of_a_project(config) || self.in_project {
            return;
        }
        let written = match self.field.as_str() {
            "networks.name" => "networks.network",
            "networks.internet" => "networks.way_out",
            _ => return,
        };
        written.clone_into(&mut self.field);
    }

    /// The file its line is in, said before it where that is not the
    /// machine's own: `atomos.project.yaml: domain:9:1`. By the project
    /// file's name, which is every project's, rather than by the path it was
    /// read at -- the claims are in the image, and an image does not depend
    /// on the directory it was built from.
    #[must_use]
    pub fn file(&self) -> String {
        if self.in_project {
            format!("{}: ", crate::project::FILE)
        } else {
            String::new()
        }
    }
}

/// Said as a failure names it: the file where it is the project's, the
/// field, and its line and column -- `atomos.project.yaml: domain:9:1` --
/// or the field and `-` for a default, and each declaration that decides the
/// claim with it after a comma: `files.from:6:11, files.replaces_atomos:8:23`
/// (docs/boot/testd.md).
impl std::fmt::Display for Origin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.at {
            Some(at) => write!(formatter, "{}{}:{at}", self.file(), self.field)?,
            None => write!(formatter, "{}:-", self.field)?,
        }
        for (field, at) in &self.also {
            write!(formatter, ", {field}:{at}")?;
        }
        Ok(())
    }
}

atomos_error::error! {
    /// Why a text is not an origin as [`Origin`]'s [`Display`](std::fmt::Display)
    /// says one.
    #[error(
        "not an origin as docs/boot/testd.md says one: `<field>:<line>:<column>`, the project's \
         file before it and other declarations after a comma, or `<field>:-`"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unsaid;
}

/// An origin read back as it is said -- the one reader of the one form
/// [`Display`](std::fmt::Display) writes, which the claims file carries and
/// the daemon's answers repeat: what `atomos test` reads a claim's place by.
impl std::str::FromStr for Origin {
    type Err = Unsaid;

    fn from_str(said: &str) -> Result<Self, Unsaid> {
        let project = format!("{}: ", crate::project::FILE);
        let (in_project, said) = said
            .strip_prefix(&project)
            .map_or((false, said), |rest| (true, rest));
        let mut declarations = said.split(", ");
        let (field, at) = declaration(declarations.next().ok_or(Unsaid)?)?;
        let mut origin = Self {
            in_project,
            ..Self::written(field, at)
        };
        // A default is said alone, of no file.
        if at.is_none() && in_project {
            return Err(Unsaid);
        }
        for other in declarations {
            let (field, Some(at)) = declaration(other)? else {
                return Err(Unsaid);
            };
            origin.also.push((field.to_owned(), at));
        }
        if at.is_none() && !origin.also.is_empty() {
            return Err(Unsaid);
        }
        Ok(origin)
    }
}

/// One declaration of an origin: its field, and its place or `-`.
fn declaration(said: &str) -> Result<(&str, Option<Location>), Unsaid> {
    if let Some(field) = said.strip_suffix(":-") {
        return named(field).map(|field| (field, None));
    }
    // Counted from one, as `Display` writes a number: no sign, no leading
    // nought, and never nought itself.
    let number = |text: &str| -> Result<u64, Unsaid> {
        if text.starts_with('0') || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Unsaid);
        }
        text.parse().map_err(|_| Unsaid)
    };
    let (rest, column) = said.rsplit_once(':').ok_or(Unsaid)?;
    let (field, line) = rest.rsplit_once(':').ok_or(Unsaid)?;
    let at = Location {
        line: number(line)?,
        column: number(column)?,
    };
    named(field).map(|field| (field, Some(at)))
}

/// A field as an origin names it: a path of words, never empty.
fn named(field: &str) -> Result<&str, Unsaid> {
    if field.is_empty() || field.contains([':', ',', ' ']) {
        return Err(Unsaid);
    }
    Ok(field)
}

#[cfg(test)]
mod tests {
    use super::{Location, Origin};

    #[test]
    fn an_origin_is_said_by_its_field_and_its_place_or_as_a_default() {
        // Partition of origins -- written in the machine's file, in the
        // project's, defaulted, made by atomos, decided by two lines -- each
        // said as docs/boot/testd.md's "origin" specifies.
        let at = Location { line: 9, column: 9 };
        let own = Origin::at("domain", at);
        assert_eq!(own.to_string(), "domain:9:9");
        assert_eq!((own.line(), own.place()), (Some(9), Some(at)));
        let theirs = Origin::in_the_project("domain", Some(at));
        assert_eq!(theirs.to_string(), "atomos.project.yaml: domain:9:9");
        let defaulted = Origin::defaulted("domain");
        assert_eq!(defaulted.to_string(), "domain:-");
        assert_eq!((defaulted.line(), defaulted.place()), (None, None));
        assert_eq!(Origin::written("domain", None), defaulted);
        // A value atomos made, at no place: a default, never line nought.
        let made = atomos_yaml::Spanned::new(true, atomos_text_location::Location::UNKNOWN);
        assert_eq!(Origin::placed("domain", &made), defaulted);
        // Two declarations deciding one claim: both said, the first's place
        // the claim's.
        let read: atomos_yaml::Spanned<bool> = atomos_yaml::read("\n\n   true\n").expect("a value");
        let both = own.clone().and("files.replaces_atomos", &read);
        assert_eq!(both.to_string(), "domain:9:9, files.replaces_atomos:3:4");
        assert_eq!(both.place(), Some(at));
        // Beside a default, or at no place, there is no second line to name.
        assert_eq!(
            Origin::defaulted("domain").and("files.replaces_atomos", &read),
            defaulted
        );
        assert_eq!(own.clone().and("files.replaces_atomos", &made), own);
        assert_eq!(
            both.also(),
            [(
                "files.replaces_atomos".to_owned(),
                Location { line: 3, column: 4 }
            )]
        );
    }

    #[test]
    fn an_origin_is_read_back_from_what_it_says_and_nothing_else_is_one() {
        // The one reader of the one form: each origin of the partition above
        // read back as it was, and each text no origin says refused -- a
        // line without its column, a line or column nought or with a leading
        // nought or a sign, in either declaration, an empty field or one with
        // a colon, a default with the project's file or a second
        // declaration, a declaration after a comma without its place.
        let at = Location { line: 9, column: 9 };
        let read: atomos_yaml::Spanned<bool> = atomos_yaml::read("\n\n   true\n").expect("a value");
        for origin in [
            Origin::at("domain", at),
            Origin::in_the_project("domain", Some(at)),
            Origin::defaulted("(always)"),
            Origin::at("files.from", at).and("files.replaces_atomos", &read),
            Origin::in_the_project("tests.unit", Some(at)).and("tests.holds", &read),
        ] {
            assert_eq!(origin.to_string().parse::<Origin>(), Ok(origin.clone()));
        }
        for unsaid in [
            "",
            "hostname",
            "hostname:4",
            "hostname:0:3",
            "hostname:4:0",
            "hostname:04:11",
            "hostname:4:011",
            "hostname:+4:11",
            "hostname:4:x",
            ":4:5",
            "a:b:4:5",
            "atomos.project.yaml: domain:-",
            "domain:-, files.from:6:11",
            "domain:9:9, files.from:-",
            "domain:9:9, files.from:6",
            "domain:9:9, files.from:0:3",
            "domain:9:9, files.from:6:0",
            "domain:9:9,files.from:6:11",
        ] {
            assert_eq!(unsaid.parse::<Origin>(), Err(super::Unsaid), "{unsaid:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn every_origin_said_is_read_back_as_it_was(
            field in "[a-z_]{1,8}(\\.[a-z_]{1,8}){0,3}|[a-z_.:, -]{0,6}",
            at in proptest::option::of((0_u64..100_000, 0_u64..500)),
            in_project in proptest::bool::ANY,
            also in proptest::collection::vec(
                ("[a-z_]{1,8}|[a-z_.:, -]{0,4}", 0_u64..1000, 0_u64..500),
                0..3,
            ),
        ) {
            // Property: whatever the constructors make -- at line or column
            // nought, a default, or a second declaration beside either --
            // its saying reads back to it, where each field it names is a
            // path as the schema writes one, and is refused where one is
            // not, never read as another origin.
            let place = at.map(|(line, column)| Location { line, column });
            let mut origin = if in_project {
                Origin::in_the_project(&field, place)
            } else {
                Origin::written(&field, place)
            };
            for (other, line, column) in also {
                let value =
                    atomos_yaml::Spanned::new((), atomos_text_location::Location::new(line, column, 0));
                origin = origin.and(&other, &value);
            }
            let said = origin.to_string();
            let read = said.parse::<Origin>();
            let named = super::named(origin.field()).is_ok()
                && origin.also().iter().all(|(other, _)| super::named(other).is_ok());
            if named {
                proptest::prop_assert_eq!(read, Ok(origin), "{}", said);
            } else {
                proptest::prop_assert_eq!(read, Err(super::Unsaid), "{}", said);
            }
        }
    }
}
