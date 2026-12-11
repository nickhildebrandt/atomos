// SPDX-License-Identifier: Apache-2.0

//! What the warnings say of a file.

use atomos_config::schema::Config;

/// What a file says of its former spellings, as the warnings say it.
pub(crate) fn former_spellings(config: &Config) -> Vec<String> {
    atomos_config::caveats::derive(config)
        .iter()
        .filter(|warning| warning.id() == "former-spelling")
        .map(|warning| warning.text.clone())
        .collect()
}
