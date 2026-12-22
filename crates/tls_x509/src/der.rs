// The part of ASN.1's DER (X.690) that certificates use: reading tag, length and value,
// and writing them.

use crate::error::Error;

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

    /// The next element: its tag, and its value without the header. Only tags of one byte
    /// and lengths of DER's shortest form are taken.
    pub fn element(&mut self) -> Result<(u8, &'a [u8]), Error> {
        Err(Error::Malformed)
    }

    /// The next element's value, if it has this tag.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let (found, value) = self.element()?;
        if found != tag {
            return Err(Error::Malformed);
        }
        Ok(value)
    }

    /// The next element's value, if it has this tag, and else nothing, with nothing read.
    pub fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Error> {
        if self.peek() != Some(tag) {
            return Ok(None);
        }
        Ok(Some(self.expect(tag)?))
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

    /// Writes an element of this tag with this value.
    pub fn element(&mut self, tag: u8, value: &[u8]) {
        let _ = (tag, value);
    }
}
