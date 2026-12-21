// SPDX-License-Identifier: Apache-2.0

//! What the tests of the crate's readers share: a scanner's document made
//! by hand, its two namespaces under the prefixes a device chose.

/// The scanner's namespace.
pub(crate) const SCAN: &str = "http://schemas.hp.com/imaging/escl/2011/05/03";

/// The Printer Working Group's semantic model.
pub(crate) const PWG: &str = "http://www.pwg.org/schemas/2010/12/sm";

/// A document whose root is `root` in the scanner's namespace, holding
/// `body`: the scanner's namespace under the prefix `scan`, the Printer
/// Working Group's under `pwg`, each as a device chose them.
pub(crate) fn document(scan: &str, pwg: &str, root: &str, body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><{scan}:{root} xmlns:{scan}=\"{SCAN}\" \
         xmlns:{pwg}=\"{PWG}\">{body}</{scan}:{root}>"
    )
}
