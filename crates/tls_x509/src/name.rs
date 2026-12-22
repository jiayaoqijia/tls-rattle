// The name of a server that a client expects, a DNS name or an IP address (RFC 9525).

/// The name of a server that a client expects.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ServerName {
    /// A DNS name in ASCII, in lower case, without a dot at the end
    Dns(String),
    /// An IPv4 address of 4 bytes, or IPv6 of 16
    Ip(Vec<u8>),
}

/// The longest DNS name, without the dot at its end (RFC 1035, 2.3.4).
const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

impl ServerName {
    /// Reads a host as a URL has it: a DNS name, an IPv4 address, or an IPv6 address in
    /// brackets or without.
    ///
    /// A DNS name has labels of letters, digits and hyphens, not at a label's ends, of 1
    /// to 63 characters. A name whose last label is all digits must be an IPv4 address of
    /// four decimal numbers without leading zeros. IPv6 has no zone (RFC 6874).
    pub fn parse(host: &str) -> Option<ServerName> {
        let bytes = host.as_bytes();
        if let (Some(b'['), Some(b']')) = (bytes.first(), bytes.last()) {
            let inner = bytes.get(1..bytes.len().saturating_sub(1))?;
            return Some(ServerName::Ip(ipv6(inner)?.to_vec()));
        }
        if contains(bytes, b':') {
            return Some(ServerName::Ip(ipv6(bytes)?.to_vec()));
        }
        let name = match bytes.last() {
            Some(b'.') => bytes.get(..bytes.len() - 1)?,
            _ => bytes,
        };
        if last_label_is_numeric(name) {
            return Some(ServerName::Ip(ipv4(name)?.to_vec()));
        }
        Some(ServerName::Dns(dns_name(name)?))
    }

    /// The name to send in the ClientHello's server_name, which has no IP addresses.
    pub fn sni(&self) -> Option<&str> {
        match self {
            ServerName::Dns(name) => Some(name.as_str()),
            ServerName::Ip(_) => None,
        }
    }
}

fn contains(bytes: &[u8], wanted: u8) -> bool {
    for byte in bytes {
        if *byte == wanted {
            return true;
        }
    }
    false
}

fn last_label_is_numeric(name: &[u8]) -> bool {
    let mut digits = 0usize;
    for byte in name {
        if *byte == b'.' {
            digits = 0;
        } else if byte.is_ascii_digit() {
            digits = digits.saturating_add(1);
        } else {
            digits = usize::MAX;
        }
    }
    digits != 0 && digits != usize::MAX
}

/// A DNS name in lower case, if it is one.
fn dns_name(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.len() > MAX_NAME {
        return None;
    }
    let mut text = String::new();
    // The length of the label so far, and its last character.
    let mut length = 0usize;
    let mut last = b'.';
    for byte in name {
        let c = byte.to_ascii_lowercase();
        if c == b'.' {
            if length == 0 || last == b'-' {
                return None;
            }
            length = 0;
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' {
            if c == b'-' && length == 0 {
                return None;
            }
            length = length.saturating_add(1);
            if length > MAX_LABEL {
                return None;
            }
        } else {
            return None;
        }
        last = c;
        text.push(c as char);
    }
    if length == 0 || last == b'-' {
        return None;
    }
    Some(text)
}

/// An IPv4 address of four decimal numbers.
fn ipv4(text: &[u8]) -> Option<[u8; 4]> {
    let mut address = [0u8; 4];
    let mut part = 0usize;
    // The number so far, and how many digits it has.
    let mut number = 0u32;
    let mut digits = 0usize;
    for byte in text {
        if *byte == b'.' {
            if digits == 0 || part >= 3 {
                return None;
            }
            address[part] = number as u8;
            part += 1;
            number = 0;
            digits = 0;
        } else if byte.is_ascii_digit() {
            if digits > 0 && number == 0 {
                // A leading zero, which some read as octal.
                return None;
            }
            number = number
                .saturating_mul(10)
                .saturating_add(byte.wrapping_sub(b'0') as u32);
            digits = digits.saturating_add(1);
            if number > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if digits == 0 || part != 3 {
        return None;
    }
    address[3] = number as u8;
    Some(address)
}

fn hex_digit(c: u8) -> Option<u16> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0') as u16),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10) as u16),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10) as u16),
        _ => None,
    }
}

/// An IPv6 address in the text of RFC 4291, 2.2: eight groups of up to four hex digits,
/// one "::" for a run of zero groups, and IPv4's form for the last 32 bits.
fn ipv6(text: &[u8]) -> Option<[u8; 16]> {
    // The groups before "::" and after it, as they come.
    let mut head = [0u16; 8];
    let mut heads = 0usize;
    let mut tail = [0u16; 8];
    let mut tails = 0usize;
    let mut gap = false;
    let mut at = 0usize;
    // A leading "::".
    if text.first() == Some(&b':') {
        if text.get(1) != Some(&b':') {
            return None;
        }
        gap = true;
        at = 2;
    }
    let mut groups_left = 8usize;
    while at < text.len() && groups_left > 0 {
        groups_left -= 1;
        // One group: hex digits up to ':' or the end, or an IPv4 address at the end.
        let mut end = at;
        let mut dotted = false;
        while end < text.len() {
            match text.get(end) {
                Some(b':') => break,
                Some(b'.') => dotted = true,
                _ => {}
            }
            end += 1;
        }
        let piece = text.get(at..end)?;
        let mut values = [0u16; 2];
        let mut count = 1usize;
        if dotted {
            if end != text.len() {
                return None;
            }
            let v4 = ipv4(piece)?;
            values[0] = ((v4[0] as u16) << 8) | v4[1] as u16;
            values[1] = ((v4[2] as u16) << 8) | v4[3] as u16;
            count = 2;
        } else {
            if piece.is_empty() || piece.len() > 4 {
                return None;
            }
            let mut value = 0u16;
            for c in piece {
                value = (value << 4) | hex_digit(*c)?;
            }
            values[0] = value;
        }
        for i in 0..2 {
            if i < count {
                if gap {
                    if tails >= 8 {
                        return None;
                    }
                    tail[tails] = values[i];
                    tails += 1;
                } else {
                    if heads >= 8 {
                        return None;
                    }
                    head[heads] = values[i];
                    heads += 1;
                }
            }
        }
        if end == text.len() {
            at = end;
            break;
        }
        // After ':', either another group or a second ':' for the gap.
        at = end + 1;
        if text.get(at) == Some(&b':') {
            if gap {
                return None;
            }
            gap = true;
            at += 1;
        } else if at == text.len() {
            // A ':' at the end.
            return None;
        }
    }
    if at < text.len() {
        return None;
    }
    let total = heads.saturating_add(tails);
    if gap {
        // "::" stands for one zero group at least.
        if total > 7 {
            return None;
        }
    } else if total != 8 {
        return None;
    }
    let mut groups = [0u16; 8];
    for i in 0..8 {
        if i < heads {
            groups[i] = head[i];
        }
    }
    for i in 0..8 {
        if i < tails {
            groups[8 - tails + i] = tail[i];
        }
    }
    let mut address = [0u8; 16];
    for i in 0..8 {
        address[2 * i] = (groups[i] >> 8) as u8;
        address[2 * i + 1] = groups[i] as u8;
    }
    Some(address)
}
