// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: AWS's examples' one key, as the one
//! signer that holds keys holds it.

use atomos_s3::signature::AccessKeys;
use atomos_secret::SecretString;

/// AWS's examples' access key.
pub(crate) const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// AWS's examples' one key, held by the one signer that holds keys.
pub(crate) fn example() -> AccessKeys {
    AccessKeys::new([(
        ACCESS_KEY.to_owned(),
        SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
    )])
    .expect("the examples' key")
}
