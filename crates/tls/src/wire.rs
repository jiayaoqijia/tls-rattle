// Reading and writing the vectors of TLS's presentation language (RFC 8446, 3): numbers
// in big-endian, and byte strings after their length in 1, 2 or 3 bytes.

/// Reads from a slice. Every method gives `None` past the end, and then reads nothing.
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

    /// The next `count` bytes.
    pub fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let found = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(found)
    }

    pub fn u8(&mut self) -> Option<u8> {
        let found = self.bytes(1)?;
        Some(*found.first()?)
    }

    pub fn u16(&mut self) -> Option<u16> {
        let found = self.bytes(2)?;
        Some(u16::from_be_bytes([*found.first()?, *found.get(1)?]))
    }

    pub fn u24(&mut self) -> Option<usize> {
        let found = self.bytes(3)?;
        let high = *found.first()? as usize;
        let middle = *found.get(1)? as usize;
        let low = *found.get(2)? as usize;
        Some((high << 16) | (middle << 8) | low)
    }

    /// A byte string after a length of one byte.
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let count = self.u8()? as usize;
        self.bytes(count)
    }

    /// A byte string after a length of two bytes.
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let count = self.u16()? as usize;
        self.bytes(count)
    }

    /// A byte string after a length of three bytes.
    pub fn vec24(&mut self) -> Option<&'a [u8]> {
        let count = self.u24()?;
        self.bytes(count)
    }
}

/// Appends a number of two bytes.
pub fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// Appends a number of three bytes, the low ones of `value`.
pub fn put_u24(out: &mut Vec<u8>, value: usize) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

/// Appends a byte string after its length of one byte. Longer ones are cut, which the
/// callers never send.
pub fn put_vec8(out: &mut Vec<u8>, value: &[u8]) {
    let value = value.get(..value.len().min(0xff)).unwrap_or(&[]);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
}

/// Appends a byte string after its length of two bytes. Longer ones are cut.
pub fn put_vec16(out: &mut Vec<u8>, value: &[u8]) {
    let value = value.get(..value.len().min(0xffff)).unwrap_or(&[]);
    put_u16(out, value.len() as u16);
    out.extend_from_slice(value);
}

/// Appends a byte string after its length of three bytes. Longer ones are cut.
pub fn put_vec24(out: &mut Vec<u8>, value: &[u8]) {
    let value = value.get(..value.len().min(0xff_ffff)).unwrap_or(&[]);
    put_u24(out, value.len());
    out.extend_from_slice(value);
}

/// A handshake message: its type, then its body after a length of three bytes.
pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(kind);
    put_vec24(&mut out, body);
    out
}

/// Whether two byte strings are equal, comparing all bytes whatever they are.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut differ = 0u8;
    for i in 0..a.len() {
        let x = match a.get(i) {
            Some(x) => *x,
            None => 0,
        };
        let y = match b.get(i) {
            Some(y) => *y,
            None => 0,
        };
        differ |= x ^ y;
    }
    differ == 0
}
