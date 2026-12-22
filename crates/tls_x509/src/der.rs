// The part of ASN.1's DER (X.690) that certificates use: reading tag, length and value,
// and writing them.
//
// Learns from X.690, 8.1 and 10.1: a tag of one byte, and a definite length in its
// shortest form. Tags of more bytes and the indefinite form are refused.

use crate::error::Error;

/// The tags that certificates use.
pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const UTC_TIME: u8 = 0x17;
pub const GENERALIZED_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// The most bytes that a length may take after its first byte.
const MAX_LENGTH_BYTES: usize = 4;

/// Reads DER from a slice, one element at a time.
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    /// Whether all was read.
    pub fn is_done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    /// The tag of the next element, if there is one.
    pub fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// What is left to read.
    pub fn rest(&self) -> &'a [u8] {
        match self.bytes.get(self.at..) {
            Some(rest) => rest,
            None => &[],
        }
    }

    /// The next element: its tag, its value without the header, and the whole element
    /// with its header. Nothing is read when it fails.
    pub fn element_whole(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), Error> {
        let rest = self.rest();
        let (tag, header, length) = match header(rest) {
            Some(found) => found,
            None => return Err(Error::Malformed),
        };
        let end = match header.checked_add(length) {
            Some(end) => end,
            None => return Err(Error::Malformed),
        };
        let value = match rest.get(header..end) {
            Some(value) => value,
            None => return Err(Error::Malformed),
        };
        let whole = match rest.get(..end) {
            Some(whole) => whole,
            None => return Err(Error::Malformed),
        };
        self.at = self.at.saturating_add(end);
        Ok((tag, value, whole))
    }

    /// The next element: its tag, and its value without the header. Only tags of one byte
    /// and lengths of DER's shortest form are taken.
    pub fn element(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let (tag, value, _) = self.element_whole()?;
        Ok((tag, value))
    }

    /// The next element's value, if it has this tag. Nothing is read when it fails.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        if self.peek() != Some(tag) {
            return Err(Error::Malformed);
        }
        let (_, value) = self.element()?;
        Ok(value)
    }

    /// The next element with its header, if it has this tag. Nothing is read when it fails.
    pub fn expect_whole(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        if self.peek() != Some(tag) {
            return Err(Error::Malformed);
        }
        let (_, _, whole) = self.element_whole()?;
        Ok(whole)
    }

    /// The next element's value, if it has this tag, and else nothing, with nothing read.
    pub fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.peek() != Some(tag) {
            return Ok(None);
        }
        Ok(Some(self.expect(tag)?))
    }

    /// Fails unless all was read.
    pub fn finish(&self) -> Result<(), Error> {
        if self.is_done() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// The tag, the size of the header and the length of the value of the element at the
/// start of `bytes`. The value itself may still be missing.
fn header(bytes: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *bytes.first()?;
    if tag & 0x1f == 0x1f {
        // A tag of more than one byte.
        return None;
    }
    let first = *bytes.get(1)?;
    if first < 0x80 {
        return Some((tag, 2, first as usize));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > MAX_LENGTH_BYTES {
        // Indefinite, or longer than any certificate.
        return None;
    }
    let mut length = 0usize;
    for i in 0..count {
        let byte = *bytes.get(2 + i)?;
        if i == 0 && byte == 0 {
            // Not the shortest form.
            return None;
        }
        length = (length << 8) | byte as usize;
    }
    if length < 0x80 {
        // The short form would have done.
        return None;
    }
    Some((tag, 2 + count, length))
}

/// The bytes of a non-negative INTEGER's value, checked to be DER's shortest form, without
/// the zero byte that keeps it positive. Negative numbers are refused.
pub fn unsigned(value: &[u8]) -> Result<&[u8], Error> {
    let first = match value.first() {
        Some(first) => *first,
        None => return Err(Error::Malformed),
    };
    if first >= 0x80 {
        return Err(Error::Malformed);
    }
    if first != 0 {
        return Ok(value);
    }
    match value.get(1) {
        None => Ok(value),
        Some(second) if *second >= 0x80 => match value.get(1..) {
            Some(rest) => Ok(rest),
            None => Err(Error::Malformed),
        },
        Some(_) => Err(Error::Malformed),
    }
}

/// Whether an INTEGER's value is in DER's shortest form: one byte at least, and no first
/// byte that only repeats the sign of the next.
pub fn is_minimal_integer(value: &[u8]) -> bool {
    let first = match value.first() {
        Some(first) => *first,
        None => return false,
    };
    match value.get(1) {
        None => true,
        Some(second) => !((first == 0 && *second < 0x80) || (first == 0xff && *second >= 0x80)),
    }
}

/// A small non-negative INTEGER's value, if it fits in a u64.
pub fn small_unsigned(value: &[u8]) -> Result<u64, Error> {
    let bytes = unsigned(value)?;
    if bytes.len() > 8 {
        return Err(Error::Unsupported);
    }
    let mut number = 0u64;
    for byte in bytes {
        number = (number << 8) | *byte as u64;
    }
    Ok(number)
}

/// The bits of a BIT STRING's value that has no unused bits.
pub fn whole_bits(value: &[u8]) -> Result<&[u8], Error> {
    match value.split_first() {
        Some((0, bits)) => Ok(bits),
        _ => Err(Error::Malformed),
    }
}

/// Writes DER.
pub struct Writer {
    pub bytes: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { bytes: Vec::new() }
    }

    /// Writes an element of this tag with this value. To nest, write the inner elements
    /// with a Writer of their own and pass its bytes.
    pub fn element(&mut self, tag: u8, value: &[u8]) {
        self.bytes.push(tag);
        let length = value.len();
        if length < 0x80 {
            self.bytes.push(length as u8);
        } else {
            let mut count = 0usize;
            let mut left = length;
            for _ in 0..8 {
                if left != 0 {
                    count += 1;
                    left >>= 8;
                }
            }
            self.bytes.push(0x80 | count as u8);
            for i in 0..8 {
                if i < count {
                    let shift = 8 * (count - 1 - i);
                    self.bytes.push((length >> shift) as u8);
                }
            }
        }
        self.bytes.extend_from_slice(value);
    }

    /// Writes bytes that are DER already.
    pub fn raw(&mut self, der: &[u8]) {
        self.bytes.extend_from_slice(der);
    }

    /// Writes a non-negative INTEGER from big-endian bytes, in DER's shortest form.
    pub fn unsigned(&mut self, number: &[u8]) {
        let mut start = 0usize;
        while start < number.len() {
            match number.get(start) {
                Some(0) => start += 1,
                _ => break,
            }
        }
        let digits = match number.get(start..) {
            Some(digits) => digits,
            None => &[],
        };
        let mut value = Vec::new();
        match digits.first() {
            None => value.push(0),
            Some(first) if *first >= 0x80 => value.push(0),
            Some(_) => {}
        }
        value.extend_from_slice(digits);
        self.element(INTEGER, &value);
    }
}
