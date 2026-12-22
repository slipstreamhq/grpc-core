//! `#![no_std]` + `alloc` order- and duplicate-preserving gRPC metadata map
//! with RFC 9110 / HTTP/2 header name and value validation and optional
//! `http::HeaderMap` conversions.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::fmt;

/// Error returned when inserting or converting invalid gRPC metadata names or values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataError {
    /// Header name was empty or contained invalid HTTP/2 token characters.
    InvalidName,
    /// Header value contained forbidden control bytes (such as CR, LF, or NUL).
    InvalidValue,
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid gRPC metadata header name"),
            Self::InvalidValue => f.write_str("invalid gRPC metadata header value"),
        }
    }
}

impl core::error::Error for MetadataError {}

/// Validates an RFC 9110 token header name and normalizes ASCII uppercase to lowercase.
fn normalize_name(name: &str) -> Result<String, MetadataError> {
    if name.is_empty() {
        return Err(MetadataError::InvalidName);
    }
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        let lower = b.to_ascii_lowercase();
        let valid = matches!(
            lower,
            b'a'..=b'z'
                | b'0'..=b'9'
                | b'!'
                | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        );
        if !valid {
            return Err(MetadataError::InvalidName);
        }
        out.push(lower as char);
    }
    Ok(out)
}

/// Validates an RFC 9110 ASCII header value (visible ASCII `0x20..=0x7E` and HTAB `0x09`).
fn validate_value(value: &str) -> Result<(), MetadataError> {
    if value
        .as_bytes()
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b))
    {
        Ok(())
    } else {
        Err(MetadataError::InvalidValue)
    }
}

/// Order-preserving, duplicate-preserving `#![no_std]` gRPC header/trailer map.
///
/// Header names are validated as RFC 9110 tokens and stored in lowercase HTTP/2
/// canonical form; values are validated to contain only safe ASCII header bytes
/// (never CR, LF, or NUL).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetadataMap {
    entries: Vec<(String, String)>,
}

impl MetadataMap {
    /// Creates an empty [`MetadataMap`] in a `const` context.
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Number of metadata entries (counting duplicate keys individually).
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this map contains no entries.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all entries from this map.
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Replaces any existing entries for `name` (case-insensitive) with a single
    /// validated `(name, value)` entry.
    ///
    /// # Errors
    /// Returns [`MetadataError`] if `name` or `value` violates HTTP/2 metadata syntax.
    pub fn insert(
        &mut self,
        name: &str,
        value: impl AsRef<str>,
    ) -> Result<(), MetadataError> {
        let key = normalize_name(name)?;
        let val = value.as_ref();
        validate_value(val)?;
        self.entries.retain(|(k, _)| k != &key);
        self.entries.push((key, val.to_owned()));
        Ok(())
    }

    /// Appends a validated `(name, value)` entry without replacing existing entries
    /// sharing the same key.
    ///
    /// # Errors
    /// Returns [`MetadataError`] if `name` or `value` violates HTTP/2 metadata syntax.
    pub fn append(
        &mut self,
        name: &str,
        value: impl AsRef<str>,
    ) -> Result<(), MetadataError> {
        let key = normalize_name(name)?;
        let val = value.as_ref();
        validate_value(val)?;
        self.entries.push((key, val.to_owned()));
        Ok(())
    }

    /// Appends all entries from `other` into `self`, preserving order and duplicates.
    pub fn append_map(&mut self, other: Self) {
        self.entries.extend(other.entries);
    }

    /// Removes all entries matching `name` (ASCII case-insensitive), returning `true`
    /// if at least one entry was removed.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.entries.len() != before
    }

    /// Returns the first value associated with `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Iterates over all values associated with `name` (ASCII case-insensitive) in
    /// insertion order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.entries
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if at least one entry matches `name` (ASCII case-insensitive).
    #[must_use]
    pub fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Iterates over all `(lowercase_name, value)` pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Converts an [`http::HeaderMap`] into a [`MetadataMap`], preserving order and
    /// duplicate keys for all valid ASCII header values.
    #[cfg(feature = "http")]
    #[must_use]
    pub fn from_http_headers(headers: &http::HeaderMap) -> Self {
        let mut out = Self::new();
        for (name, value) in headers {
            if let Ok(val_str) = value.to_str() {
                let _ = out.append(name.as_str(), val_str);
            }
        }
        out
    }

    /// Converts this [`MetadataMap`] into an [`http::HeaderMap`], preserving order
    /// and duplicate keys.
    ///
    /// # Errors
    /// Returns [`MetadataError`] if any entry fails [`http::HeaderName`] or
    /// [`http::HeaderValue`] conversion.
    #[cfg(feature = "http")]
    pub fn to_http_headers(&self) -> Result<http::HeaderMap, MetadataError> {
        let mut map = http::HeaderMap::with_capacity(self.entries.len());
        for (k, v) in &self.entries {
            let name = http::HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| MetadataError::InvalidName)?;
            let val =
                http::HeaderValue::from_str(v).map_err(|_| MetadataError::InvalidValue)?;
            map.append(name, val);
        }
        Ok(map)
    }

    /// Internal fast-path insert for already-validated static header names and values.
    pub(crate) fn insert_prevalidated(&mut self, name: &str, value: String) {
        self.entries.retain(|(k, _)| k != name);
        self.entries.push((name.to_owned(), value));
    }
}

impl IntoIterator for MetadataMap {
    type Item = (String, String);
    type IntoIter = alloc::vec::IntoIter<(String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a> IntoIterator for &'a MetadataMap {
    type Item = (&'a str, &'a str);
    type IntoIter = core::iter::Map<
        core::slice::Iter<'a, (String, String)>,
        fn(&'a (String, String)) -> (&'a str, &'a str),
    >;

    fn into_iter(self) -> Self::IntoIter {
        fn borrow_pair(pair: &(String, String)) -> (&str, &str) {
            (pair.0.as_str(), pair.1.as_str())
        }
        self.entries.iter().map(borrow_pair)
    }
}

#[cfg(feature = "http")]
impl From<&http::HeaderMap> for MetadataMap {
    fn from(headers: &http::HeaderMap) -> Self {
        Self::from_http_headers(headers)
    }
}

#[cfg(feature = "http")]
impl From<http::HeaderMap> for MetadataMap {
    fn from(headers: http::HeaderMap) -> Self {
        Self::from_http_headers(&headers)
    }
}

#[cfg(feature = "http")]
impl TryFrom<&MetadataMap> for http::HeaderMap {
    type Error = MetadataError;

    fn try_from(map: &MetadataMap) -> Result<Self, Self::Error> {
        map.to_http_headers()
    }
}

#[cfg(feature = "http")]
impl TryFrom<MetadataMap> for http::HeaderMap {
    type Error = MetadataError;

    fn try_from(map: MetadataMap) -> Result<Self, Self::Error> {
        map.to_http_headers()
    }
}
