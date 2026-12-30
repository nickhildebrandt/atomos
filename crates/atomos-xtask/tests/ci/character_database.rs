// SPDX-License-Identifier: Apache-2.0

//! The fixture's character database: of no line, and the width table it
//! makes, as the conformance rule C-UNICODE-1 reads them.

use crate::Fixture;

impl Fixture {
    /// A character database of no line, and the width table it makes.
    pub(super) fn character_database(&self) {
        let database = atomos_conformance::character_database::FILES.map(|file| {
            let header = if file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            };
            self.write(
                &format!(
                    "{}{file}",
                    atomos_conformance::character_database::DIRECTORY
                ),
                &header,
            );
            header
        });
        // Under the fixture's workspace's licence: no member of its holds
        // the table (C-LICENCE-2).
        let table = atomos_conformance::character_database::generated_under(
            database.each_ref().map(String::as_str),
            "Apache-2.0",
        )
        .expect("a table");
        self.write(atomos_conformance::character_database::TABLE, &table);
    }
}
