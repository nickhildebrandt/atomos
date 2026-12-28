// SPDX-License-Identifier: Apache-2.0

//! The SQLite reader, over databases SQLite itself wrote
//! (`tests/fixtures/gnome-web/make-fixtures.py`) and over small ones laid
//! here byte by byte, each to reach one of the reader's refusals.

use super::{Cell, Error, MAGIC, MOST_COLUMNS, columns, read, record, varint, widened};

const HISTORY: &[u8] = include_bytes!("../../../tests/fixtures/gnome-web/ephy-history.db");
const ALTERED: &[u8] = include_bytes!("../../../tests/fixtures/gnome-web/ephy-history-altered.db");

/// The fixture's page size.
const FIXTURE_PAGE: usize = 4096;

/// The page size of the databases laid here.
const PAGE: usize = 512;

/// `value` as SQLite's varint, for values below 2^56.
fn encoded(mut value: u64) -> Vec<u8> {
    let mut groups = vec![u8::try_from(value & 0x7f).unwrap()];
    value >>= 7;
    while value > 0 {
        groups.push(u8::try_from(value & 0x7f).unwrap() | 0x80);
        value >>= 7;
    }
    groups.reverse();
    groups
}

/// A record of `values`, each a serial type and its bytes.
fn laid(values: &[(u64, &[u8])]) -> Vec<u8> {
    let types: Vec<u8> = values.iter().flat_map(|(kind, _)| encoded(*kind)).collect();
    let mut record = encoded(u64::try_from(types.len() + 1).unwrap());
    record.extend(types);
    for (_, bytes) in values {
        record.extend_from_slice(bytes);
    }
    record
}

/// The serial type and bytes of `text`.
fn text(text: &str) -> (u64, &[u8]) {
    (13 + 2 * u64::try_from(text.len()).unwrap(), text.as_bytes())
}

/// A leaf's cell: the payload's length, the row's number, the payload.
fn leaf_cell(rowid: u64, payload: &[u8]) -> Vec<u8> {
    let mut cell = encoded(u64::try_from(payload.len()).unwrap());
    cell.extend(encoded(rowid));
    cell.extend_from_slice(payload);
    cell
}

/// An interior page's cell: its left child and its key.
fn interior_cell(child: u32, key: u64) -> Vec<u8> {
    let mut cell = child.to_be_bytes().to_vec();
    cell.extend(encoded(key));
    cell
}

/// A B-tree page of `kind` holding `cells`, its right child `right`.
fn page(kind: u8, first: bool, cells: &[Vec<u8>], right: u32) -> Vec<u8> {
    let mut page = vec![0; PAGE];
    let header = if first { 100 } else { 0 };
    page[header] = kind;
    page[header + 3..header + 5]
        .copy_from_slice(&u16::try_from(cells.len()).unwrap().to_be_bytes());
    let pointers = header + if kind == 0x05 { 12 } else { 8 };
    page[header + 8..header + 12].copy_from_slice(&right.to_be_bytes());
    let mut end = PAGE;
    for (index, cell) in cells.iter().enumerate() {
        end -= cell.len();
        page[end..end + cell.len()].copy_from_slice(cell);
        let pointer = u16::try_from(end).unwrap().to_be_bytes();
        page[pointers + 2 * index..pointers + 2 * index + 2].copy_from_slice(&pointer);
    }
    page
}

/// The schema's row for the table `name`, rooted at `root`.
fn schema_row(rowid: u64, name: &str, root: (u64, &[u8]), statement: &str) -> Vec<u8> {
    leaf_cell(
        rowid,
        &laid(&[text("table"), text(name), text(name), root, text(statement)]),
    )
}

/// A database of `pages`, the first the schema's.
fn database(pages: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = pages.concat();
    bytes[..16].copy_from_slice(MAGIC);
    bytes[16..18].copy_from_slice(&u16::try_from(PAGE).unwrap().to_be_bytes());
    bytes[56..60].copy_from_slice(&1_u32.to_be_bytes());
    bytes
}

/// A database whose table `t` (`a INTEGER PRIMARY KEY, b`) on page 2
/// holds `rows`.
fn table_of(rows: &[Vec<u8>]) -> Vec<u8> {
    let schema = page(
        0x0d,
        true,
        &[schema_row(
            1,
            "t",
            (1, &[2]),
            "CREATE TABLE t (a INTEGER PRIMARY KEY, b)",
        )],
        0,
    );
    database(&[schema, page(0x0d, false, rows, 0)])
}

#[test]
fn gnome_web_s_tables_read_with_their_columns_and_every_row() {
    let database = read(HISTORY).unwrap();
    let urls = database.table("urls").unwrap();
    assert_eq!(urls.rows.len(), 300);
    let id = urls.column("id").unwrap();
    let title = urls.column("title").unwrap();
    let url = urls.column("url").unwrap();
    assert!(urls.column("pinned").is_some());
    assert!(urls.column("absent").is_none());
    let seventh = urls
        .rows
        .iter()
        .find(|row| row[id].integer() == Some(7))
        .unwrap();
    assert_eq!(seventh[title].text().unwrap(), "x".repeat(10_000));
    assert_eq!(seventh[url].text(), Some("https://example.org/page/7"));
    let eighth = urls
        .rows
        .iter()
        .find(|row| row[id].integer() == Some(8))
        .unwrap();
    assert_eq!(eighth[title].text(), Some(""));
    assert_eq!(eighth[title].integer(), None);
    assert_eq!(eighth[id].text(), None);
    let visits = database.table("VISITS").unwrap();
    assert_eq!(visits.rows.len(), 2001);
    assert_eq!(
        database.table("absent").unwrap_err().to_string(),
        "the database has no table absent"
    );
}

#[test]
fn a_column_added_later_holds_nothing_in_the_rows_before_it() {
    let urls = read(ALTERED).unwrap().table("urls").unwrap();
    let pinned = urls.column("pinned").unwrap();
    assert_eq!(*urls.columns.last().unwrap(), "pinned");
    assert!(urls.rows.iter().all(|row| row[pinned] == Cell::Null));
}

#[test]
fn a_header_not_sqlite_s_is_refused() {
    assert_eq!(read(b"SQLite format 3\0").unwrap_err(), Error::Header);
    assert_eq!(read(&[0; 100]).unwrap_err(), Error::Header);
    for size in [0_u16, 1000, 256] {
        let mut sized = HISTORY.to_vec();
        sized[16..18].copy_from_slice(&size.to_be_bytes());
        assert_eq!(read(&sized).unwrap_err(), Error::Header, "{size}");
    }
    let mut largest = HISTORY.to_vec();
    largest[16..18].copy_from_slice(&1_u16.to_be_bytes());
    assert!(read(&largest).is_ok());
    let mut reserved = HISTORY.to_vec();
    reserved[16..18].copy_from_slice(&512_u16.to_be_bytes());
    reserved[20] = 64;
    assert_eq!(read(&reserved).unwrap_err(), Error::Header);
    let mut utf16 = HISTORY.to_vec();
    utf16[56..60].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(read(&utf16).unwrap_err(), Error::Encoding);
    assert_eq!(
        Error::Encoding.to_string(),
        "the database keeps its text in UTF-16, which is not read"
    );
    let mut empty = HISTORY.to_vec();
    empty[56..60].copy_from_slice(&0_u32.to_be_bytes());
    assert!(read(&empty).is_ok());
}

#[test]
fn a_b_tree_s_cycle_or_a_page_outside_the_file_is_refused() {
    // The table of addresses: its root, page 3, is an interior page.
    let right = 2 * FIXTURE_PAGE + 8;
    let mut cycle = HISTORY.to_vec();
    cycle[right..right + 4].copy_from_slice(&3_u32.to_be_bytes());
    assert_eq!(
        read(&cycle).unwrap().table("urls").unwrap_err(),
        Error::Damaged(3)
    );
    let mut outside = HISTORY.to_vec();
    outside[right..right + 4].copy_from_slice(&1000_u32.to_be_bytes());
    assert_eq!(
        read(&outside).unwrap().table("urls").unwrap_err(),
        Error::Damaged(1000)
    );
    let mut kind = HISTORY.to_vec();
    kind[2 * FIXTURE_PAGE] = 0x0a;
    assert_eq!(
        read(&kind).unwrap().table("urls").unwrap_err(),
        Error::Damaged(3)
    );
    let mut pointer = HISTORY.to_vec();
    pointer[2 * FIXTURE_PAGE + 12..2 * FIXTURE_PAGE + 14]
        .copy_from_slice(&0xffff_u16.to_be_bytes());
    assert_eq!(
        read(&pointer).unwrap().table("urls").unwrap_err(),
        Error::Damaged(3)
    );
    assert_eq!(
        Error::Damaged(3).to_string(),
        "the database is damaged at page 3"
    );
}

#[test]
fn an_overflow_chain_in_a_circle_or_to_no_page_is_refused() {
    // Page 5 is the first overflow page of the long title; its first
    // four bytes name the next.
    let next = 4 * FIXTURE_PAGE;
    assert_eq!(&HISTORY[next..next + 4], &6_u32.to_be_bytes());
    let mut circle = HISTORY.to_vec();
    circle[next..next + 4].copy_from_slice(&5_u32.to_be_bytes());
    assert!(matches!(
        read(&circle).unwrap().table("urls"),
        Err(Error::Damaged(_))
    ));
    let mut nowhere = HISTORY.to_vec();
    nowhere[next..next + 4].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(
        read(&nowhere).unwrap().table("urls").unwrap_err(),
        Error::Damaged(0)
    );
}

#[test]
fn every_serial_type_reads_as_its_value() {
    let real = 2.5_f64.to_bits().to_be_bytes();
    let row = laid(&[
        (0, &[]),
        (1, &[0xff]),
        (2, &[0x01, 0x00]),
        (3, &[0x80, 0, 0]),
        (4, &[0, 0, 1, 0]),
        (5, &[0, 0, 0, 0, 1, 0]),
        (6, &[0xff; 8]),
        (7, &real),
        (8, &[]),
        (9, &[]),
        (14, &[0xde]),
        text("caf\u{e9}"),
    ]);
    assert_eq!(
        record(&row).unwrap(),
        [
            Cell::Null,
            Cell::Integer(-1),
            Cell::Integer(256),
            Cell::Integer(-8_388_608),
            Cell::Integer(256),
            Cell::Integer(256),
            Cell::Integer(-1),
            Cell::Real(2.5),
            Cell::Integer(0),
            Cell::Integer(1),
            Cell::Blob(vec![0xde]),
            Cell::Text("caf\u{e9}".to_owned()),
        ]
    );
    assert_eq!(record(&laid(&[(10, &[])])), None);
    assert_eq!(record(&laid(&[(11, &[])])), None);
    // A value that runs past the record's end.
    assert_eq!(record(&[2, 6, 1, 2]), None);
    assert_eq!(record(&[2, 21, 1]), None);
    assert_eq!(record(&[]), None);
    assert_eq!(record(&[3, 0x81]), None);
}

#[test]
fn a_varint_of_nine_bytes_gives_all_eight_bits_of_its_last() {
    assert_eq!(varint(&[0xff; 9], 0), Some((u64::MAX, 9)));
    assert_eq!(varint(&[0x81, 0x00], 0), Some((128, 2)));
    assert_eq!(varint(&[0x81], 0), None);
    assert_eq!(varint(&[0xff; 8], 0), None);
    assert_eq!(encoded(300), [0x82, 0x2c]);
}

#[test]
fn a_create_table_statement_names_its_columns_and_its_row_number() {
    let (names, alias) = columns(
        "CREATE TABLE t (\"A\" INTEGER PRIMARY KEY, [b] TEXT, `c` REAL DEFAULT (1, 2), \
         PRIMARY KEY (a), CONSTRAINT x UNIQUE (b), FOREIGN KEY (c) REFERENCES u (d), \
         UNIQUE (b), CHECK (c > 0),)",
    )
    .unwrap();
    assert_eq!(names, ["a", "b", "c"]);
    assert_eq!(alias, Some(0));
    assert_eq!(
        columns("CREATE TABLE t (a TEXT, b INTEGER)").unwrap(),
        (vec!["a".to_owned(), "b".to_owned()], None)
    );
    assert_eq!(columns("CREATE TABLE t"), None);
    assert_eq!(columns("CREATE TABLE t )("), None);
    let most: Vec<String> = (0..MOST_COLUMNS).map(|index| format!("c{index}")).collect();
    let statement = format!("CREATE TABLE t ({})", most.join(", "));
    assert_eq!(columns(&statement).unwrap().0, most);
    assert_eq!(columns(&statement.replace(')', ", more)")), None);
}

#[test]
fn rows_given_more_values_than_a_file_of_their_length_holds_are_refused() {
    let read = || vec![(1, vec![Cell::Null]), (2, Vec::new()), (3, Vec::new())];
    assert_eq!(
        widened(read(), 2, Some(0), 6).unwrap(),
        [
            vec![Cell::Integer(1), Cell::Null],
            vec![Cell::Integer(2), Cell::Null],
            vec![Cell::Integer(3), Cell::Null]
        ]
    );
    assert_eq!(widened(read(), 2, None, 5), None);
}

#[test]
fn a_table_laid_by_hand_reads_with_its_row_numbers() {
    let bytes = table_of(&[
        leaf_cell(5, &laid(&[(0, &[]), text("five")])),
        leaf_cell(300, &laid(&[(0, &[])])),
    ]);
    let rows = read(&bytes).unwrap().table("t").unwrap();
    assert_eq!(rows.columns, ["a", "b"]);
    assert_eq!(
        rows.rows,
        [
            vec![Cell::Integer(5), Cell::Text("five".to_owned())],
            vec![Cell::Integer(300), Cell::Null]
        ]
    );
}

#[test]
fn a_cell_or_a_record_out_of_its_bounds_is_refused() {
    // A record whose second value's type is SQLite's reserved 10.
    let reserved = table_of(&[leaf_cell(1, &laid(&[(0, &[]), (10, &[])]))]);
    assert_eq!(
        read(&reserved).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    // A payload longer than the file.
    let mut long = encoded(1 << 20);
    long.extend(encoded(1));
    let long = table_of(&[long]);
    assert_eq!(
        read(&long).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    // A payload as long as a varint's nine bytes can say, 2^64 - 1:
    // counted with the cell's own bytes, it would overflow.
    let mut endless = vec![0xff; 9];
    endless.extend(encoded(1));
    let endless = table_of(&[endless]);
    assert_eq!(
        read(&endless).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    // A payload that names an overflow page beyond the page's end.
    let mut spilling = encoded(600);
    spilling.extend(encoded(1));
    let spilling = table_of(&[spilling]);
    assert_eq!(
        read(&spilling).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    // A cell whose varints run past the page.
    let mut cut = table_of(&[]);
    cut[PAGE + 3..PAGE + 5].copy_from_slice(&1_u16.to_be_bytes());
    cut[PAGE + 8..PAGE + 10].copy_from_slice(&u16::try_from(PAGE - 1).unwrap().to_be_bytes());
    cut[2 * PAGE - 1] = 0x80;
    assert_eq!(
        read(&cut).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    let mut rowid = table_of(&[]);
    rowid[PAGE + 3..PAGE + 5].copy_from_slice(&1_u16.to_be_bytes());
    rowid[PAGE + 8..PAGE + 10].copy_from_slice(&u16::try_from(PAGE - 2).unwrap().to_be_bytes());
    rowid[2 * PAGE - 2] = 0x01;
    rowid[2 * PAGE - 1] = 0x80;
    assert_eq!(
        read(&rowid).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    // A page whose cell pointers all name one cell: its payload read
    // again and again would be longer than the file.
    let value = "v".repeat(300);
    let mut aliased = table_of(&[leaf_cell(1, &laid(&[(0, &[]), text(&value)]))]);
    let cell = aliased[PAGE + 8..PAGE + 10].to_vec();
    aliased[PAGE + 3..PAGE + 5].copy_from_slice(&10_u16.to_be_bytes());
    for index in 1..10 {
        aliased[PAGE + 8 + 2 * index..PAGE + 10 + 2 * index].copy_from_slice(&cell);
    }
    assert_eq!(
        read(&aliased).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    // A page that names more cell pointers than it holds.
    let mut pointers = table_of(&[]);
    pointers[PAGE + 3..PAGE + 5].copy_from_slice(&0xffff_u16.to_be_bytes());
    assert_eq!(
        read(&pointers).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
}

/// A database whose one row holds a text of `length` bytes, its payload
/// `local` bytes on the leaf and the rest on one overflow page.
fn spilled(length: usize, local: usize) -> Vec<u8> {
    let value = vec![b'y'; length];
    let payload = laid(&[(0, &[]), text(std::str::from_utf8(&value).unwrap())]);
    let mut cell = encoded(u64::try_from(payload.len()).unwrap());
    cell.extend(encoded(1));
    cell.extend_from_slice(&payload[..local]);
    cell.extend(3_u32.to_be_bytes());
    let schema = page(
        0x0d,
        true,
        &[schema_row(
            1,
            "t",
            (1, &[2]),
            "CREATE TABLE t (a INTEGER PRIMARY KEY, b)",
        )],
        0,
    );
    let mut overflow = vec![0; PAGE];
    overflow[4..4 + payload.len() - local].copy_from_slice(&payload[local..]);
    database(&[schema, page(0x0d, false, &[cell], 0), overflow])
}

#[test]
fn a_payload_spilling_into_overflow_pages_reads_whole() {
    // 600 bytes on pages of 512: 92 on the leaf, 508 on one overflow page.
    let rows = read(&spilled(596, 92)).unwrap().table("t").unwrap();
    assert_eq!(rows.rows[0][1].text().unwrap().len(), 596);
    // 478 bytes, one more than a leaf holds: the least a leaf keeps, 39,
    // on it, the 439 others on the overflow page.
    let rows = read(&spilled(474, 39)).unwrap().table("t").unwrap();
    assert_eq!(rows.rows[0][1].text().unwrap().len(), 474);
}

#[test]
fn a_tree_deeper_than_is_read_is_refused() {
    let schema = page(
        0x0d,
        true,
        &[schema_row(1, "t", (1, &[2]), "CREATE TABLE t (a)")],
        0,
    );
    let mut pages = vec![schema];
    for number in 2..=70_u32 {
        pages.push(page(0x05, false, &[], number + 1));
    }
    pages.push(page(0x0d, false, &[], 0));
    let bytes = database(&pages);
    assert!(matches!(
        read(&bytes).unwrap().table("t"),
        Err(Error::Damaged(_))
    ));
    // Two levels read: an interior page and its leaves.
    let schema = page(
        0x0d,
        true,
        &[schema_row(1, "t", (1, &[2]), "CREATE TABLE t (a)")],
        0,
    );
    let interior = page(0x05, false, &[interior_cell(3, 1)], 4);
    let left = page(0x0d, false, &[leaf_cell(1, &laid(&[(1, &[7])]))], 0);
    let right = page(0x0d, false, &[leaf_cell(2, &laid(&[(1, &[8])]))], 0);
    let bytes = database(&[schema, interior, left, right]);
    assert_eq!(
        read(&bytes).unwrap().table("t").unwrap().rows,
        [vec![Cell::Integer(7)], vec![Cell::Integer(8)]]
    );
}

#[test]
fn a_schema_row_naming_no_table_this_reader_reads_is_refused() {
    let schema = page(
        0x0d,
        true,
        &[schema_row(1, "t", (1, &[2]), "CREATE TABLE t")],
        0,
    );
    let bytes = database(&[schema, page(0x0d, false, &[], 0)]);
    assert_eq!(
        read(&bytes).unwrap().table("t").unwrap_err(),
        Error::Damaged(2)
    );
    let schema = page(
        0x0d,
        true,
        &[schema_row(
            1,
            "t",
            (6, &[0, 0, 0, 1, 0, 0, 0, 0]),
            "CREATE TABLE t (a)",
        )],
        0,
    );
    let bytes = database(&[schema]);
    assert_eq!(
        read(&bytes).unwrap().table("t").unwrap_err(),
        Error::Damaged(1)
    );
    let index = leaf_cell(
        1,
        &laid(&[
            text("index"),
            text("t"),
            text("t"),
            (1, &[2]),
            text("CREATE INDEX t"),
        ]),
    );
    let bytes = database(&[page(0x0d, true, &[index], 0)]);
    assert_eq!(
        read(&bytes).unwrap().table("t").unwrap_err(),
        Error::NoTable("t".to_owned())
    );
}
