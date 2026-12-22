// SPDX-License-Identifier: Apache-2.0

//! Quirks as data (SC-23): one table, looked up by the beginning of a
//! scanner's make and model in any case. What each quirk does is proven
//! against the simulator in `tests/client.rs`.

use atomos_escl::quirks::{Quirks, TABLE, of};

#[test]
fn a_scanner_takes_the_quirks_of_every_row_it_begins_with() {
    let retrying = Quirks {
        retry_on_missing_first_page: true,
        ..Quirks::default()
    };
    let loading = Quirks {
        status_before_load: true,
        ..Quirks::default()
    };
    let localhost = Quirks {
        localhost_as_host: true,
        ..Quirks::default()
    };
    let porting = Quirks {
        port_in_host: true,
        ..Quirks::default()
    };
    let pausing = Quirks {
        pause_between_feeder_pages: true,
        ..Quirks::default()
    };
    for (make_and_model, quirks) in [
        // The Xerox B205 and B215 say their model alone, as sane-airscan
        // matches them.
        ("B205", retrying),
        ("b215", retrying),
        ("RICOH IM C3000", loading),
        ("Ricoh", loading),
        ("HP LaserJet MFP M630", localhost),
        ("HP Color LaserJet FlowMFP M578", localhost),
        ("Brother MFC-L2710DW series", pausing),
        ("brother ADS-2700W", pausing),
        // A Brother's name, and HP's others, are no row's.
        ("Brother", Quirks::default()),
        ("BrotherMFC", Quirks::default()),
        ("HP LaserJet MFP M430", Quirks::default()),
        ("HP Color LaserJet Pro M478f-9f", Quirks::default()),
        ("EPSON ET-3750 Series", porting),
        ("Epson WF-C579R", porting),
        // Epson's name alone, or run into a model, is no row's.
        ("EPSON", Quirks::default()),
        ("EPSONET", Quirks::default()),
        ("Canon LiDE 400", Quirks::default()),
        ("Xerox", Quirks::default()),
        ("B210", Quirks::default()),
        ("", Quirks::default()),
        ("Rico\u{e9}", Quirks::default()),
    ] {
        assert_eq!(of(make_and_model), quirks, "{make_and_model:?}");
    }
}

#[test]
fn every_row_names_its_devices_and_where_its_quirk_was_found() {
    for row in TABLE {
        assert_ne!(row.prefix, "");
        assert_ne!(row.quirks, Quirks::default(), "{}", row.prefix);
        assert!(row.why.contains("sane-airscan's quirk_"), "{}", row.why);
        assert_eq!(of(row.prefix), row.quirks, "{}", row.prefix);
    }
}
