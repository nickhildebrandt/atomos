// SPDX-License-Identifier: Apache-2.0

//! The kit's scripts that make its fixtures fetch what they fetch where its
//! publisher agrees a post-quantum key exchange, as the line's recipes do
//! (atomos-base-line's
//! `a_source_is_fetched_where_its_publisher_agrees_a_post_quantum_exchange`).

use std::path::Path;

/// kernel.org's hosts that agree a classical exchange alone, each with the
/// one its publisher serves the same files from with a hybrid one: the
/// hosts of the line's recipes' test, measured on 2026-12-28 --
/// cdn.kernel.org speaks TLS 1.2 alone, mirrors.edge.kernel.org X25519
/// alone.
const MOVED: [(&str, &str); 2] = [
    ("https://cdn.kernel.org/pub/", "https://www.kernel.org/pub/"),
    (
        "https://mirrors.edge.kernel.org/pub/",
        "https://www.kernel.org/pub/",
    ),
];

/// Each host of [`MOVED`] `text` fetches from, with the one to fetch from
/// instead.
fn classical(text: &str) -> Vec<(&'static str, &'static str)> {
    MOVED
        .into_iter()
        .filter(|(classical, _)| text.contains(classical))
        .collect()
}

/// Verifies: D-20261227-1555-8. Technique: exhaustive, fault-injection.
/// Oracle: reference.
///
/// Every `make-fixtures.sh` of the kit's data -- found by the kit's own
/// directory -- fetches from no host of kernel.org's that agrees a
/// classical exchange alone (the coordinator's ruling of 2026-12-28; brief
/// kernelownconfig, addendum); the line that fetched Linux's release from
/// cdn.kernel.org until 2026-12-30 is refused, naming where to fetch it.
#[test]
fn a_fixtures_script_fetches_where_its_publisher_agrees_a_post_quantum_exchange() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("data");
    let mut read = 0;
    for entry in std::fs::read_dir(&data).expect("the kit's data") {
        let script = entry
            .expect("an entry of the kit's data")
            .path()
            .join("make-fixtures.sh");
        if script.is_file() {
            let text = std::fs::read_to_string(&script).expect("the script");
            assert_eq!(
                classical(&text),
                Vec::<(&str, &str)>::new(),
                "{}",
                script.display()
            );
            read += 1;
        }
    }
    assert!(read > 0, "no make-fixtures.sh in {}", data.display());

    let before =
        r#"curl -sSfLO "https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-$version.tar.xz""#;
    assert_eq!(
        classical(before),
        [("https://cdn.kernel.org/pub/", "https://www.kernel.org/pub/")]
    );
    let after = before.replace("cdn.kernel.org", "www.kernel.org");
    assert_eq!(classical(&after), Vec::<(&str, &str)>::new());
}
