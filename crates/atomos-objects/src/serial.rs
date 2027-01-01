// SPDX-License-Identifier: Apache-2.0

//! The vocabulary's validated texts in serde's data model, the one
//! interface of serialisation the workspace shares (decision 0007): each is
//! written as its text, a string, and read by its own `read`, so that a
//! format reading one refuses what its constructor refuses, with that
//! refusal, and a value read is the value its text names in its one
//! spelling -- a unit's name with its suffix, a path below a link of the
//! root held below the directory it leads to.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};

use crate::{
    Aggregate, BusName, DbusName, DeviceName, DirectiveName, DropInTarget, HttpsUrl, Line,
    ModuleName, Name, NormalPath, Object, PackageName, ParameterName, Port, ProjectPath,
    SectionName, SocketKey, SysctlKey, TreePath, UnitName, Variable, Word,
};

/// A visitor of a string, which `read` takes or refuses.
struct Text<T, E> {
    /// The type's reader.
    read: fn(&str) -> Result<T, E>,
    /// What a format is told was expected.
    expected: &'static str,
}

impl<T, E: fmt::Display> Visitor<'_> for Text<T, E> {
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.expected)
    }

    fn visit_str<F: de::Error>(self, text: &str) -> Result<T, F> {
        (self.read)(text).map_err(F::custom)
    }
}

/// A type of the vocabulary written as its text and read by its `read`.
macro_rules! serial_text {
    ($($type:ident),+ $(,)?) => {
        $(
            impl serde::Serialize for $type {
                fn serialize<S: serde::Serializer>(
                    &self,
                    serializer: S,
                ) -> Result<S::Ok, S::Error> {
                    serializer.collect_str(self)
                }
            }

            impl<'de> serde::Deserialize<'de> for $type {
                fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                    deserializer.deserialize_str(Text {
                        read: Self::read,
                        expected: concat!("the text of a ", stringify!($type)),
                    })
                }
            }
        )+
    };
}

serial_text!(
    Line,
    Name,
    ParameterName,
    Word,
    Variable,
    SectionName,
    DirectiveName,
    UnitName,
    SysctlKey,
    ModuleName,
    BusName,
    PackageName,
    DeviceName,
    ProjectPath,
    HttpsUrl,
    DbusName,
    DropInTarget,
    Aggregate,
    Object,
    TreePath,
    NormalPath,
    Port,
    SocketKey,
);

#[cfg(test)]
mod tests {
    use std::fmt::Display;

    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use crate::{
        Aggregate, BusName, DbusName, DeviceName, DirectiveName, DropInTarget, HttpsUrl, Line,
        ModuleName, Name, NormalPath, Object, PackageName, ParameterName, Port, ProjectPath,
        SectionName, SocketKey, SysctlKey, TreePath, UnitName, Variable, Word,
    };

    /// `text` read as a `T` through a format of serde's, and the value
    /// written back: its text in the format and its own text.
    fn through<T: Serialize + DeserializeOwned + Display>(text: &str) -> (String, String) {
        let quoted = format!("\"{text}\"");
        let value: T = atomos_json::from_str(&quoted)
            .unwrap_or_else(|error| panic!("{quoted}: {}", atomos_error::said(&error)));
        let written = atomos_json::to_string(&value)
            .unwrap_or_else(|error| panic!("{quoted}: {}", atomos_error::said(&error)));
        (written, value.to_string())
    }

    /// `text` refused as a `T` through a format, saying why.
    fn refused<T: DeserializeOwned>(json: &str) -> String {
        match atomos_json::from_str::<T>(json) {
            Ok(_) => panic!("{json} read"),
            Err(error) => error.to_string(),
        }
    }

    /// A text read through a format and written back.
    type Through = fn(&str) -> (String, String);

    /// Verifies: REQ-RESOURCE-13. Technique: partition, one text of each
    /// type of the vocabulary. Oracle: each type's own reader and its text.
    #[test]
    fn every_validated_text_is_written_as_its_text_and_read_by_its_reader() {
        let cases: [(&str, Through); 23] = [
            ("Welcome home", through::<Line>),
            ("kea", through::<Name>),
            ("quiet", through::<ParameterName>),
            ("x,y=z", through::<Word>),
            ("LANG", through::<Variable>),
            ("Service", through::<SectionName>),
            ("ExecStart", through::<DirectiveName>),
            ("sshd.service", through::<UnitName>),
            ("net.ipv4.ip_forward", through::<SysctlKey>),
            ("usb_storage", through::<ModuleName>),
            ("org.example.Service", through::<BusName>),
            ("openssh-server", through::<PackageName>),
            ("eth0", through::<DeviceName>),
            ("files/motd", through::<ProjectPath>),
            ("https://example.org/a", through::<HttpsUrl>),
            ("system:org.example.Service", through::<DbusName>),
            ("logind.conf", through::<DropInTarget>),
            ("firewall", through::<Aggregate>),
            ("account:kea", through::<Object>),
            ("/etc/motd", through::<TreePath>),
            ("/etc/motd", through::<NormalPath>),
            ("tcp/22", through::<Port>),
            ("inet:host:tcp/22:10.0.0.1", through::<SocketKey>),
        ];
        for (text, through) in cases {
            assert_eq!(through(text), (format!("\"{text}\""), text.to_owned()));
        }
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition -- a second spelling,
    /// a text the reader refuses, a value that is no string. Oracle: the
    /// types' readers, which hold the one spelling and say each refusal.
    #[test]
    fn a_text_is_read_in_its_one_spelling_and_refused_as_its_reader_refuses_it() {
        assert_eq!(
            through::<NormalPath>("/lib/x").1,
            "/usr/lib/x",
            "a path below a link of the root is held below the directory it leads to"
        );
        assert_eq!(through::<UnitName>("nftables").1, "nftables.service");
        let said = refused::<Name>("\"a b\"");
        assert!(
            said.starts_with(
                "the value is no name: it holds a character other than a letter, a digit"
            ),
            "{said}"
        );
        let said = refused::<TreePath>("\"etc\"");
        assert!(
            said.starts_with(
                "the text is no absolute path in its one spelling: it does not start with /"
            ),
            "{said}"
        );
        let said = refused::<Name>("1");
        assert!(said.contains("expected the text of a Name"), "{said}");
    }
}
