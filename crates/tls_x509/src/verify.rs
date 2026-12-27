// Checking a chain of certificates, as RFC 5280, 6.1, and the CA/Browser Forum's rules
// for the web ask, and a self-signed certificate on its own.
//
// Learns from rustls-webpki's shape of the search: from the leaf up, through the
// certificates that the peer sent in any order, each step checked before its signature,
// with limits on the depth and on the signatures checked in all.

use crate::certificate::{Certificate, oid};
use crate::der::{self, Reader};
use crate::error::Error;
use crate::name::ServerName;
use crate::roots::Roots;

/// What the leaf certificate is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Usage {
    /// A server's, which must hold the name that the client asked for
    Server,
    /// A client's
    Client,
}

/// The most intermediate certificates in a path.
const MAX_INTERMEDIATES: usize = 6;
/// The most certificates that are read from a chain, the leaf's included.
const MAX_CHAIN: usize = 16;
/// The most signatures that one search checks, and the most steps it takes.
const MAX_SIGNATURES: usize = 64;
const MAX_STEPS: usize = 256;
/// The most comparisons of names with name constraints that one search makes, as Go's
/// crypto/x509 and rustls-webpki have it. They come before any signature, and a chain
/// that fits in a TLS message could ask for billions.
const MAX_COMPARISONS: usize = 250_000;

/// Bits of keyUsage (RFC 5280, 4.2.1.3), counted from the first.
const DIGITAL_SIGNATURE: u16 = 0x8000;
const KEY_CERT_SIGN: u16 = 0x8000 >> 5;

/// The tags of GeneralName (RFC 5280, 4.2.1.6) that are checked here.
const DNS_NAME: u8 = 0x82;
const IP_ADDRESS: u8 = 0x87;

/// The extensions that may be critical here. certificatePolicies is read as if
/// anyPolicy were asked for, so it limits nothing (RFC 5280, 6.1.2 (c)). The policies'
/// constraints and mappings are not done, so those extensions fail when critical.
const KNOWN_CRITICAL: [&[u8]; 6] = [
    oid::BASIC_CONSTRAINTS,
    oid::KEY_USAGE,
    oid::EXT_KEY_USAGE,
    oid::SUBJECT_ALT_NAME,
    oid::NAME_CONSTRAINTS,
    oid::CERTIFICATE_POLICIES,
];

/// Checks a chain as a peer sent it, its own certificate first: each one is signed by the
/// next or by a root, all hold at `now` (seconds since 1970), the issuers may sign others,
/// the leaf is for `usage`, and for a server it holds `name`. The other certificates may
/// come in any order, and those that aren't needed are ignored.
///
/// `name` is checked whenever it is given, also for a client. Name constraints are kept
/// for dNSName and iPAddress; an issuer with constraints of other kinds is refused.
pub fn verify_chain(
    chain: &[Vec<u8>],
    roots: &Roots,
    usage: Usage,
    name: Option<&ServerName>,
    now: u64,
) -> Result<(), Error> {
    let leaf = match chain.first() {
        Some(der) => Certificate::parse(der)?,
        None => return Err(Error::Empty),
    };
    check_time(&leaf, now)?;
    check_critical(&leaf)?;
    check_leaf_use(&leaf, usage)?;
    if let Some(name) = name {
        check_name(&leaf, name)?;
    }
    let mut issuers: Vec<Certificate> = Vec::new();
    // An issuer that can't be read is left out; its error is the last resort.
    let mut unread: Option<Error> = None;
    let mut count = 1usize;
    for der in chain {
        if count > 1 && count <= MAX_CHAIN {
            match Certificate::parse(der) {
                Ok(certificate) => issuers.push(certificate),
                Err(error) => note(&mut unread, error),
            }
        }
        count = count.saturating_add(1);
    }
    let mut search = Search {
        leaf: &leaf,
        issuers: &issuers,
        roots,
        usage,
        now,
        path: [0; MAX_INTERMEDIATES],
        depth: 0,
        signatures: 0,
        comparisons: MAX_COMPARISONS,
        error: None,
    };
    match search.run() {
        Ok(()) => Ok(()),
        Err(error) => match (error, unread) {
            (Error::UnknownIssuer, Some(other)) => Err(other),
            _ => Err(error),
        },
    }
}

/// Checks a certificate that signs itself, as libp2p's are (its TLS specification): it
/// is valid at `now` and its signature holds with its own key. Its other contents are the
/// caller's to check.
pub fn check_self_signed(certificate: &Certificate, now: u64) -> Result<(), Error> {
    check_time(certificate, now)?;
    if !certificate.is_signed_by(&certificate.key) {
        return Err(Error::BadSignature);
    }
    Ok(())
}

/// Keeps the first error.
fn note(slot: &mut Option<Error>, error: Error) {
    if slot.is_none() {
        *slot = Some(error);
    }
}

/// The search for a path from the leaf to a root.
struct Search<'a> {
    leaf: &'a Certificate,
    issuers: &'a [Certificate],
    roots: &'a Roots,
    usage: Usage,
    now: u64,
    /// Indices into `issuers`: the leaf's issuer first
    path: [usize; MAX_INTERMEDIATES],
    depth: usize,
    signatures: usize,
    /// The comparisons of names with constraints that are left
    comparisons: usize,
    /// The first reason that a step failed
    error: Option<Error>,
}

impl<'a> Search<'a> {
    /// The certificate at the top of the path.
    fn top(&self) -> Option<&'a Certificate> {
        if self.depth == 0 {
            return Some(self.leaf);
        }
        let index = *self.path.get(self.depth - 1)?;
        self.issuers.get(index)
    }

    /// Whether the budget allows one more signature, which it then counts.
    fn spend(&mut self) -> bool {
        if self.signatures >= MAX_SIGNATURES {
            note(&mut self.error, Error::TooLong);
            return false;
        }
        self.signatures += 1;
        true
    }

    fn in_path(&self, index: usize) -> bool {
        for i in 0..MAX_INTERMEDIATES {
            if i < self.depth && self.path[i] == index {
                return true;
            }
        }
        false
    }

    /// Whether a root signed `certificate`.
    fn ends_at_root(&mut self, certificate: &Certificate) -> bool {
        for anchor in &self.roots.anchors {
            if anchor.subject == certificate.issuer {
                if !self.spend() {
                    return false;
                }
                if certificate.is_signed_by(&anchor.key) {
                    return true;
                }
                note(&mut self.error, Error::BadSignature);
            }
        }
        false
    }

    /// Whether `issuers[index]` may sign the top of the path, and does.
    fn may_extend(&mut self, top: &Certificate, index: usize) -> bool {
        let issuers = self.issuers;
        let candidate = match issuers.get(index) {
            Some(candidate) => candidate,
            None => return false,
        };
        if candidate.subject != top.issuer || self.in_path(index) {
            return false;
        }
        if self.depth >= MAX_INTERMEDIATES {
            note(&mut self.error, Error::TooLong);
            return false;
        }
        if let Err(error) = self.check_candidate(candidate) {
            note(&mut self.error, error);
            return false;
        }
        if !self.spend() {
            return false;
        }
        if !top.is_signed_by(&candidate.key) {
            note(&mut self.error, Error::BadSignature);
            return false;
        }
        true
    }

    /// The checks of an issuer that would come at `self.depth` in the path.
    fn check_candidate(&mut self, candidate: &Certificate) -> Result<(), Error> {
        check_time(candidate, self.now)?;
        check_critical(candidate)?;
        check_issuer_use(candidate, self.depth, self.usage)?;
        if let Some(constraints) = candidate.extension(oid::NAME_CONSTRAINTS) {
            let constraints = Constraints::parse(&constraints.value)?;
            let leaf = self.leaf;
            let issuers = self.issuers;
            constraints.check(leaf, &mut self.comparisons)?;
            for i in 0..MAX_INTERMEDIATES {
                if i < self.depth {
                    if let Some(below) = issuers.get(self.path[i]) {
                        constraints.check(below, &mut self.comparisons)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Looks for a path, depth first. Each step tries the roots for the top of the path,
    /// then puts the next issuer that fits on it, or else takes the top away.
    fn run(&mut self) -> Result<(), Error> {
        // Where the search of each level goes on: the next index into `issuers`.
        let mut next = [0usize; MAX_INTERMEDIATES + 1];
        let mut roots_tried = [false; MAX_INTERMEDIATES + 1];
        for _ in 0..MAX_STEPS {
            let top = match self.top() {
                Some(top) => top,
                None => return Err(Error::UnknownIssuer),
            };
            let level = self.depth;
            if level > MAX_INTERMEDIATES {
                return Err(Error::TooLong);
            }
            if !roots_tried[level] {
                roots_tried[level] = true;
                if self.ends_at_root(top) {
                    return Ok(());
                }
            }
            let mut pushed = false;
            let start = next[level];
            for index in start..self.issuers.len() {
                next[level] = index + 1;
                if self.may_extend(top, index) {
                    pushed = true;
                    break;
                }
                // No other path is worth the search.
                if self.comparisons == 0 {
                    return Err(Error::TooLong);
                }
            }
            if pushed {
                let index = next[level].saturating_sub(1);
                if level < MAX_INTERMEDIATES {
                    self.path[level] = index;
                    self.depth = level + 1;
                    next[level + 1] = 0;
                    roots_tried[level + 1] = false;
                }
            } else if level == 0 {
                return Err(self.failure());
            } else {
                self.depth = level - 1;
            }
        }
        note(&mut self.error, Error::TooLong);
        Err(self.failure())
    }

    fn failure(&self) -> Error {
        match self.error {
            Some(error) => error,
            None => Error::UnknownIssuer,
        }
    }
}

fn check_time(certificate: &Certificate, now: u64) -> Result<(), Error> {
    if now < certificate.not_before {
        return Err(Error::NotYetValid);
    }
    if now > certificate.not_after {
        return Err(Error::Expired);
    }
    Ok(())
}

/// Refuses critical extensions that aren't known here.
fn check_critical(certificate: &Certificate) -> Result<(), Error> {
    for extension in &certificate.extensions {
        if extension.critical {
            let mut known = false;
            for i in 0..KNOWN_CRITICAL.len() {
                if extension.oid.as_slice() == KNOWN_CRITICAL[i] {
                    known = true;
                }
            }
            if !known {
                return Err(Error::Unsupported);
            }
        }
    }
    Ok(())
}

/// basicConstraints (RFC 5280, 4.2.1.9): whether it is a CA, and its path length.
fn basic_constraints(certificate: &Certificate) -> Result<(bool, Option<u64>), Error> {
    let extension = match certificate.extension(oid::BASIC_CONSTRAINTS) {
        Some(extension) => extension,
        None => return Ok((false, None)),
    };
    let mut outer = Reader::new(&extension.value);
    let mut fields = Reader::new(outer.expect(der::SEQUENCE)?);
    outer.finish()?;
    let is_ca = match fields.optional(der::BOOLEAN)? {
        None => false,
        Some([0xff]) => true,
        Some([0x00]) => false,
        Some(_) => return Err(Error::Malformed),
    };
    let path_length = match fields.optional(der::INTEGER)? {
        None => None,
        Some(value) => Some(der::small_unsigned(value)?),
    };
    fields.finish()?;
    Ok((is_ca, path_length))
}

/// keyUsage's first sixteen bits, if it is there.
fn key_usage(certificate: &Certificate) -> Result<Option<u16>, Error> {
    let extension = match certificate.extension(oid::KEY_USAGE) {
        Some(extension) => extension,
        None => return Ok(None),
    };
    let mut outer = Reader::new(&extension.value);
    let value = outer.expect(der::BIT_STRING)?;
    outer.finish()?;
    let (unused, bits) = match value.split_first() {
        Some((unused, bits)) => (*unused, bits),
        None => return Err(Error::Malformed),
    };
    if unused > 7 || (bits.is_empty() && unused != 0) {
        return Err(Error::Malformed);
    }
    let mut first = 0u16;
    if let Some(byte) = bits.first() {
        first |= (*byte as u16) << 8;
    }
    if let Some(byte) = bits.get(1) {
        first |= *byte as u16;
    }
    Ok(Some(first))
}

/// Whether extKeyUsage, if it is there, allows `usage`; also anyExtendedKeyUsage, if
/// `any` is true.
fn allows_use(certificate: &Certificate, usage: Usage, any: bool) -> Result<bool, Error> {
    let extension = match certificate.extension(oid::EXT_KEY_USAGE) {
        Some(extension) => extension,
        None => return Ok(true),
    };
    let wanted = match usage {
        Usage::Server => oid::SERVER_AUTH,
        Usage::Client => oid::CLIENT_AUTH,
    };
    let mut outer = Reader::new(&extension.value);
    let all = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut list = Reader::new(all);
    let mut allowed = false;
    for _ in 0..all.len() {
        if list.is_done() {
            break;
        }
        let purpose = list.expect(der::OID)?;
        if purpose == wanted || (any && purpose == oid::ANY_EXT_KEY_USAGE) {
            allowed = true;
        }
    }
    list.finish()?;
    Ok(allowed)
}

/// The leaf: not a CA, its key may sign, and its extended key usage, if any, names the
/// use. anyExtendedKeyUsage isn't enough, as for rustls-webpki and the CA/Browser Forum.
fn check_leaf_use(leaf: &Certificate, usage: Usage) -> Result<(), Error> {
    let (is_ca, _) = basic_constraints(leaf)?;
    if is_ca {
        return Err(Error::WrongUse);
    }
    if let Some(bits) = key_usage(leaf)? {
        if bits & DIGITAL_SIGNATURE == 0 {
            return Err(Error::WrongUse);
        }
    }
    if !allows_use(leaf, usage, false)? {
        return Err(Error::WrongUse);
    }
    Ok(())
}

/// An issuer with `below` intermediates under it in the path: a CA that may sign
/// certificates, with room for those below, and with an extended key usage, if any,
/// that names the use or any use.
fn check_issuer_use(issuer: &Certificate, below: usize, usage: Usage) -> Result<(), Error> {
    let (is_ca, path_length) = basic_constraints(issuer)?;
    if !is_ca {
        return Err(Error::NotCa);
    }
    if let Some(bits) = key_usage(issuer)? {
        if bits & KEY_CERT_SIGN == 0 {
            return Err(Error::NotCa);
        }
    }
    if let Some(length) = path_length {
        if below as u64 > length {
            return Err(Error::TooLong);
        }
    }
    if !allows_use(issuer, usage, true)? {
        return Err(Error::WrongUse);
    }
    Ok(())
}

/// The names of subjectAltName of these two kinds: (tag, value).
fn alt_names(certificate: &Certificate) -> Result<Vec<(u8, &[u8])>, Error> {
    let mut found = Vec::new();
    let extension = match certificate.extension(oid::SUBJECT_ALT_NAME) {
        Some(extension) => extension,
        None => return Ok(found),
    };
    let mut outer = Reader::new(&extension.value);
    let all = outer.expect(der::SEQUENCE)?;
    outer.finish()?;
    let mut list = Reader::new(all);
    for _ in 0..all.len() {
        if list.is_done() {
            break;
        }
        let (tag, value) = list.element()?;
        if tag == DNS_NAME || tag == IP_ADDRESS {
            found.push((tag, value));
        }
    }
    list.finish()?;
    Ok(found)
}

/// The name that the client asked for, among subjectAltName's (RFC 9525, 6). The
/// subject's common name is not looked at.
fn check_name(leaf: &Certificate, name: &ServerName) -> Result<(), Error> {
    for (tag, value) in alt_names(leaf)? {
        let fits = match name {
            ServerName::Dns(reference) => tag == DNS_NAME && dns_fits(value, reference.as_bytes()),
            ServerName::Ip(address) => tag == IP_ADDRESS && value == address.as_slice(),
        };
        if fits {
            return Ok(());
        }
    }
    Err(Error::WrongName)
}

/// The rest of a name after its first label and its dot, if it has one.
fn after_first_label(name: &[u8]) -> Option<&[u8]> {
    for i in 0..name.len() {
        if name.get(i) == Some(&b'.') {
            if i == 0 {
                return None;
            }
            return name.get(i + 1..);
        }
    }
    None
}

/// Whether a dNSName of a certificate fits the name asked for, without regard to case.
/// A wildcard is only the whole first label, covers one label, and needs two labels at
/// least after it (RFC 9525, 6.3).
pub fn dns_fits(presented: &[u8], reference: &[u8]) -> bool {
    if let Some(rest) = presented.strip_prefix(b"*.") {
        if after_first_label(rest).is_none() {
            return false;
        }
        return match after_first_label(reference) {
            Some(reference_rest) => {
                !reference_rest.is_empty() && rest.eq_ignore_ascii_case(reference_rest)
            }
            None => false,
        };
    }
    !presented.is_empty() && presented.eq_ignore_ascii_case(reference)
}

/// Whether a DNS name is in the subtree of a constraint (RFC 5280, 4.2.1.10): the name
/// itself and the names under it, or with a dot in front only those under it. An empty
/// constraint holds all.
pub fn dns_within(name: &[u8], constraint: &[u8]) -> bool {
    if constraint.is_empty() {
        return true;
    }
    if name.len() < constraint.len() {
        return false;
    }
    let start = name.len() - constraint.len();
    let tail = match name.get(start..) {
        Some(tail) => tail,
        None => return false,
    };
    if !tail.eq_ignore_ascii_case(constraint) {
        return false;
    }
    if constraint.first() == Some(&b'.') {
        return start > 0;
    }
    start == 0 || (start >= 1 && name.get(start - 1) == Some(&b'.'))
}

/// Whether a constraint takes out some name that a wildcard "*.rest" covers.
pub fn wildcard_meets(name: &[u8], constraint: &[u8]) -> bool {
    if dns_within(name, constraint) {
        return true;
    }
    let rest = match name.strip_prefix(b"*.") {
        Some(rest) => rest,
        None => return false,
    };
    // A constraint "label.rest", one label under the wildcard's rest.
    match after_first_label(constraint) {
        Some(constraint_rest) => constraint_rest.eq_ignore_ascii_case(rest),
        None => false,
    }
}

/// Whether an address is in the subnet of a constraint: the address and then the mask.
pub fn ip_within(address: &[u8], constraint: &[u8]) -> bool {
    let n = address.len();
    if constraint.len() != n.saturating_mul(2) {
        return false;
    }
    for i in 0..n {
        let (a, c, m) = match (
            address.get(i),
            constraint.get(i),
            constraint.get(n.saturating_add(i)),
        ) {
            (Some(a), Some(c), Some(m)) => (*a, *c, *m),
            _ => return false,
        };
        if a & m != c & m {
            return false;
        }
    }
    true
}

/// nameConstraints (RFC 5280, 4.2.1.10) of the kinds dNSName and iPAddress.
struct Constraints<'a> {
    permitted: Vec<(u8, &'a [u8])>,
    excluded: Vec<(u8, &'a [u8])>,
}

impl<'a> Constraints<'a> {
    fn parse(value: &'a [u8]) -> Result<Constraints<'a>, Error> {
        let mut outer = Reader::new(value);
        let mut fields = Reader::new(outer.expect(der::SEQUENCE)?);
        outer.finish()?;
        let permitted = match fields.optional(0xa0)? {
            Some(subtrees) => Constraints::subtrees(subtrees)?,
            None => Vec::new(),
        };
        let excluded = match fields.optional(0xa1)? {
            Some(subtrees) => Constraints::subtrees(subtrees)?,
            None => Vec::new(),
        };
        fields.finish()?;
        Ok(Constraints {
            permitted,
            excluded,
        })
    }

    /// GeneralSubtrees, with minimum 0 and no maximum, as RFC 5280 asks.
    fn subtrees(all: &'a [u8]) -> Result<Vec<(u8, &'a [u8])>, Error> {
        let mut found = Vec::new();
        let mut list = Reader::new(all);
        for _ in 0..all.len() {
            if list.is_done() {
                break;
            }
            let mut subtree = Reader::new(list.expect(der::SEQUENCE)?);
            let (tag, base) = subtree.element()?;
            if !subtree.is_done() {
                return Err(Error::Unsupported);
            }
            if tag == IP_ADDRESS {
                if base.len() != 8 && base.len() != 32 {
                    return Err(Error::Malformed);
                }
            } else if tag != DNS_NAME {
                return Err(Error::Unsupported);
            }
            found.push((tag, base));
        }
        list.finish()?;
        Ok(found)
    }

    /// Whether the names of `certificate` keep to the constraints. Each name takes one
    /// comparison and one for each subtree from `left`; once there are too few, all of
    /// them are gone and it gives TooLong.
    fn check(&self, certificate: &Certificate, left: &mut usize) -> Result<(), Error> {
        let cost = self
            .permitted
            .len()
            .saturating_add(self.excluded.len())
            .saturating_add(1);
        for (tag, name) in alt_names(certificate)? {
            if *left < cost {
                *left = 0;
                return Err(Error::TooLong);
            }
            *left = left.saturating_sub(cost);
            let mut any_permitted = false;
            let mut permitted = false;
            for (kind, base) in &self.permitted {
                if *kind == tag {
                    any_permitted = true;
                    if within(tag, name, base) {
                        permitted = true;
                    }
                }
            }
            if any_permitted && !permitted {
                return Err(Error::WrongName);
            }
            for (kind, base) in &self.excluded {
                if *kind == tag {
                    let hit = if tag == DNS_NAME {
                        wildcard_meets(name, base)
                    } else {
                        within(tag, name, base)
                    };
                    if hit {
                        return Err(Error::WrongName);
                    }
                }
            }
        }
        Ok(())
    }
}

fn within(tag: u8, name: &[u8], base: &[u8]) -> bool {
    if tag == DNS_NAME {
        dns_within(name, base)
    } else {
        ip_within(name, base)
    }
}
