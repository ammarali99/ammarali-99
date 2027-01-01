//! The internet company: its name, from the address that the home has on the internet.
//!
//! Part of A1, which loads this file. It asks nobody: everything comes from a table in the app.
//!
//! The table isn't there yet, so no address has a name.
//!
//! VERSION: 0.0.1
//!
//! CHANGELOG
//! 0.0.1 -- Only the place for it: what the rest of the app calls.

use std::net::Ipv4Addr;

pub const VERSION: &str = "0.0.1";

/// A company as people know it, and not as the owner of a range is written.
#[derive(Debug, PartialEq)]
pub struct Company {
    /// A fixed word, such as "earthlink".
    pub id: String,
    pub en: String,
    pub ar: String,
}

/// All companies of the table, for a person to choose from.
pub fn companies() -> &'static [Company] {
    &[]
}

/// Whose address this is. None: it isn't a public one, or the table doesn't know it.
pub fn name_of(_address: Ipv4Addr) -> Option<&'static Company> {
    None
}

/// A name that a person typed, safe to show and to send. None if nothing is left of it.
pub fn clean_name(_text: &str) -> Option<String> {
    None
}
