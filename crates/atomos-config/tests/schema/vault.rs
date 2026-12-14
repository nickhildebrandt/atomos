// SPDX-License-Identifier: Apache-2.0

//! The vault: the one way it opens.

use atomos_config::error::Error;

use crate::common::projects::alone;

#[test]
fn a_vault_opens_one_of_three_ways_and_says_nothing_else() {
    for bad in [
        "vault:\n  unlock: hope\n",
        "vault:\n  unlock: tpm\n  pcrs: [7]\n",
    ] {
        let error = alone(bad).expect_err("refused");
        assert!(
            matches!(error, Error::Parse { .. }),
            "{bad}: {}",
            atomos_journal::said(&error)
        );
    }
}
