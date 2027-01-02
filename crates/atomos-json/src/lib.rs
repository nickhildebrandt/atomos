// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `serde_json`: `src/lib.rs`; changed for atomos, without features and
//! with `json_value` its own.
//!
//! atomos's one JSON: text read into Rust values and written from them
//! through serde's `Deserialize` and `Serialize`, the one interface of
//! serialisation the workspace shares (decision 0007). It is `serde_json`
//! adopted (roadmap M3.104) -- its reader, its writer, its untyped
//! [`Value`] and the [`json!`] macro -- with what no member calls taken out,
//! every float read back to exactly the one written, and no `unsafe`. Beside
//! it, [`canonical`] writes and reads RFC 8785's canonical form, the one
//! text of a value a digest or a signature is taken over.
//!
//! A refusal names the kind of what it read, never the value or the word
//! (CONTRIBUTING §6, C-SECRET-1): text, an integer, a map, an unknown
//! field or variant, at its line and column and with what the type took
//! there -- where `serde_json` said the string, the number or the name it
//! read, which may be a secret written in the wrong place.
//!
//! JSON is text that holds objects of named members, arrays, strings,
//! numbers, booleans and null:
//!
//! ```json
//! {
//!     "name": "John Doe",
//!     "age": 43,
//!     "address": {
//!         "street": "10 Downing Street",
//!         "city": "London"
//!     },
//!     "phones": [
//!         "+44 1234567",
//!         "+44 2345678"
//!     ]
//! }
//! ```
//!
//! There are three common ways that you might find yourself needing to work
//! with JSON data in Rust.
//!
//!  - **As text data.** An unprocessed string of JSON data that you receive on
//!    an HTTP endpoint, read from a file, or prepare to send to a remote
//!    server.
//!  - **As an untyped or loosely typed representation.** Maybe you want to
//!    check that some JSON data is valid before passing it on, but without
//!    knowing the structure of what it contains. Or you want to do very basic
//!    manipulations like insert a key in a particular spot.
//!  - **As a strongly typed Rust data structure.** When you expect all or most
//!    of your data to conform to a particular structure and want to get real
//!    work done without JSON's loosey-goosey nature tripping you up.
//!
//! The crate converts between each of these representations.
//!
//! # Operating on untyped JSON values
//!
//! Any valid JSON data can be manipulated in the following recursive enum
//! representation. This data structure is [`atomos_json::Value`][value].
//!
//! ```
//! # use atomos_json::{Number, Map};
//! #
//! enum Value {
//!     Null,
//!     Bool(bool),
//!     Number(Number),
//!     String(String),
//!     Array(Vec<Value>),
//!     Object(Map<String, Value>),
//! }
//! ```
//!
//! A string of JSON data can be parsed into a `atomos_json::Value` by the
//! [`atomos_json::from_str`][from_str] function. There is also [`from_slice`]
//! for parsing from a byte slice `&[u8]` and [`from_reader`] for parsing from
//! any `io::Read` like a File or a TCP stream.
//!
//! ```
//! use atomos_json::{Error, Value};
//!
//! fn untyped_example() -> Result<(), Error> {
//!     // Some JSON input data as a &str. Maybe this comes from the user.
//!     let data = r#"
//!         {
//!             "name": "John Doe",
//!             "age": 43,
//!             "phones": [
//!                 "+44 1234567",
//!                 "+44 2345678"
//!             ]
//!         }"#;
//!
//!     // Parse the string of data into atomos_json::Value.
//!     let v: Value = atomos_json::from_str(data)?;
//!
//!     // Access parts of the data by indexing with square brackets.
//!     println!("Please call {} at the number {}", v["name"], v["phones"][0]);
//!
//!     Ok(())
//! }
//! #
//! # fn main() {
//! #     untyped_example().unwrap();
//! # }
//! ```
//!
//! The result of square bracket indexing like `v["name"]` is a borrow of the
//! data at that index, so the type is `&Value`. A JSON map can be indexed with
//! string keys, while a JSON array can be indexed with integer keys. If the
//! type of the data is not right for the type with which it is being indexed,
//! or if a map does not contain the key being indexed, or if the index into a
//! vector is out of bounds, the returned element is `Value::Null`.
//!
//! When a `Value` is printed, it is printed as a JSON string. So in the code
//! above, the output looks like `Please call "John Doe" at the number "+44
//! 1234567"`. The quotation marks appear because `v["name"]` is a `&Value`
//! containing a JSON string and its JSON representation is `"John Doe"`.
//! Printing as a plain string without quotation marks involves converting from
//! a JSON string to a Rust string with [`as_str()`] or avoiding the use of
//! `Value` as described in the following section.
//!
//! [`as_str()`]: crate::Value::as_str
//!
//! The `Value` representation is sufficient for very basic tasks but can be
//! tedious to work with for anything more significant. Error handling is
//! verbose to implement correctly, for example imagine trying to detect the
//! presence of unrecognized fields in the input data. The compiler is powerless
//! to help you when you make a mistake, for example imagine typoing `v["name"]`
//! as `v["nmae"]` in one of the dozens of places it is used in your code.
//!
//! # Parsing JSON as strongly typed data structures
//!
//! Serde provides a powerful way of mapping JSON data into Rust data structures
//! largely automatically.
//!
//! ```
//! use serde::{Deserialize, Serialize};
//! use atomos_json::Error;
//!
//! #[derive(Serialize, Deserialize)]
//! struct Person {
//!     name: String,
//!     age: u8,
//!     phones: Vec<String>,
//! }
//!
//! fn typed_example() -> Result<(), Error> {
//!     // Some JSON input data as a &str. Maybe this comes from the user.
//!     let data = r#"
//!         {
//!             "name": "John Doe",
//!             "age": 43,
//!             "phones": [
//!                 "+44 1234567",
//!                 "+44 2345678"
//!             ]
//!         }"#;
//!
//!     // Parse the string of data into a Person object. This is exactly the
//!     // same function as the one that produced atomos_json::Value above, but
//!     // now we are asking it for a Person as output.
//!     let p: Person = atomos_json::from_str(data)?;
//!
//!     // Do things just like with any other Rust data structure.
//!     println!("Please call {} at the number {}", p.name, p.phones[0]);
//!
//!     Ok(())
//! }
//! #
//! # fn main() {
//! #     typed_example().unwrap();
//! # }
//! ```
//!
//! This is the same `atomos_json::from_str` function as before, but this time we
//! assign the return value to a variable of type `Person` so Serde will
//! automatically interpret the input data as a `Person` and produce informative
//! error messages if the layout does not conform to what a `Person` is expected
//! to look like.
//!
//! Any type that implements Serde's `Deserialize` trait can be deserialized
//! this way. This includes built-in Rust standard library types like `Vec<T>`
//! and `BTreeMap<K, V>`, as well as any structs or enums annotated with
//! `#[derive(Deserialize)]`.
//!
//! Once we have `p` of type `Person`, our IDE and the Rust compiler can help us
//! use it correctly like they do for any other Rust code. The IDE can
//! autocomplete field names to prevent typos, which was impossible in the
//! `atomos_json::Value` representation. And the Rust compiler can check that
//! when we write `p.phones[0]`, then `p.phones` is guaranteed to be a
//! `Vec<String>` so indexing into it makes sense and produces a `String`.
//!
//! # Constructing JSON values
//!
//! The [`json!` macro][macro] builds an `atomos_json::Value` in JSON's own
//! syntax.
//!
//! ```
//! use atomos_json::json;
//!
//! fn main() {
//!     // The type of `john` is `atomos_json::Value`
//!     let john = json!({
//!         "name": "John Doe",
//!         "age": 43,
//!         "phones": [
//!             "+44 1234567",
//!             "+44 2345678"
//!         ]
//!     });
//!
//!     println!("first phone number: {}", john["phones"][0]);
//!
//!     // Convert to a string of JSON and print it out
//!     println!("{}", john.to_string());
//! }
//! ```
//!
//! The `Value::to_string()` function converts a `atomos_json::Value` into a
//! `String` of JSON text.
//!
//! One neat thing about the `json!` macro is that variables and expressions can
//! be interpolated directly into the JSON value as you are building it. Serde
//! will check at compile time that the value you are interpolating is able to
//! be represented as JSON.
//!
//! ```
//! # use atomos_json::json;
//! #
//! # fn random_phone() -> u16 { 0 }
//! #
//! let full_name = "John Doe";
//! let age_last_year = 42;
//!
//! // The type of `john` is `atomos_json::Value`
//! let john = json!({
//!     "name": full_name,
//!     "age": age_last_year + 1,
//!     "phones": [
//!         format!("+44 {}", random_phone())
//!     ]
//! });
//! ```
//!
//! This is convenient, but it has the problem `Value` had before: the IDE and
//! the Rust compiler cannot help if it is wrong. Serialising strongly typed
//! data structures into JSON text can.
//!
//! # Creating JSON by serializing data structures
//!
//! A data structure can be converted to a JSON string by
//! [`atomos_json::to_string`][to_string]. There is also
//! [`atomos_json::to_vec`][to_vec] which serializes to a `Vec<u8>` and
//! [`atomos_json::to_writer`][to_writer] which serializes to any `io::Write`
//! such as a File or a TCP stream.
//!
//! ```
//! use serde::{Deserialize, Serialize};
//! use atomos_json::Error;
//!
//! #[derive(Serialize, Deserialize)]
//! struct Address {
//!     street: String,
//!     city: String,
//! }
//!
//! fn print_an_address() -> Result<(), Error> {
//!     // Some data structure.
//!     let address = Address {
//!         street: "10 Downing Street".to_owned(),
//!         city: "London".to_owned(),
//!     };
//!
//!     // Serialize it to a JSON string.
//!     let j = atomos_json::to_string(&address)?;
//!
//!     // Print, write to a file, or send to an HTTP server.
//!     println!("{}", j);
//!
//!     Ok(())
//! }
//! #
//! # fn main() {
//! #     print_an_address().unwrap();
//! # }
//! ```
//!
//! Any type that implements Serde's `Serialize` trait can be serialized this
//! way. This includes built-in Rust standard library types like `Vec<T>` and
//! `BTreeMap<K, V>`, as well as any structs or enums annotated with
//! `#[derive(Serialize)]`.
//!
//! [value]: crate::Value
//! [from_str]: crate::from_str
//! [from_slice]: crate::from_slice
//! [from_reader]: crate::from_reader
//! [to_string]: crate::to_string
//! [to_vec]: crate::to_vec
//! [to_writer]: crate::to_writer
//! [macro]: crate::json

#![forbid(unsafe_code)]

pub use crate::de::{Deserializer, StreamDeserializer, from_reader, from_slice, from_str};
pub use crate::error::{Category, Error};
pub use crate::map::Map;
pub use crate::number::Number;
pub use crate::ser::{
    NUMBER_AS_WRITTEN, to_string, to_string_pretty, to_vec, to_vec_pretty, to_writer,
    to_writer_pretty,
};
pub use crate::styled::{Colours, Style, to_writer_styled};
pub use crate::value::{Value, from_value, to_value, wiped};

mod macros;

pub mod canonical;
mod de;
mod error;
mod iter;
mod lexical;
mod map;
mod number;
mod read;
mod scratch;
mod ser;
mod styled;
mod value;

/// The value [`json!`] makes of an expression: its serialisation, a NaN or
/// an infinity `null` as `serde_json` makes it, or the end of the program
/// where it is no JSON -- a map whose keys are not strings, or a value
/// whose serialisation fails -- saying the error with every cause
/// (CONTRIBUTING §5d rule 39). Public because `json!` expands
/// in its caller's crate; called by nothing else. The refusal's branch is
/// here, not in the expansion, so that no caller holds a line no run of
/// it reaches.
#[doc(hidden)]
#[track_caller]
pub fn json_value<T: serde::Serialize>(value: T) -> Value {
    match value::to_value_lenient(value) {
        Ok(value) => value,
        Err(error) => panic!(
            "json! takes a value that serialises to JSON: {}",
            atomos_error::said(&error)
        ),
    }
}
