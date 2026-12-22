// The tests. The certificates and keys under `vectors/` come from `vectors/make.sh`.

mod certificate;
mod chain;
mod der;
mod fuzz;
mod make;
mod name;
mod pem;
mod system;

use crate::{Error, Roots, pem_certificates};

/// The time at which the tests check: 2026-06-01 00:00:00 UTC.
pub const NOW: u64 = 1_780_272_000;

/// A file of `vectors/`.
pub fn vector(name: &str) -> Vec<u8> {
    let path = format!("{}/vectors/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&path).unwrap_or_else(|_| panic!("no {path}"))
}

/// The certificate of `vectors/NAME.pem`, in DER.
pub fn cert(name: &str) -> Vec<u8> {
    let mut all = pem_certificates(&vector(&format!("{name}.pem"))).unwrap();
    assert_eq!(all.len(), 1, "{name}");
    all.remove(0)
}

/// Roots of these certificates.
pub fn roots(names: &[&str]) -> Roots {
    let mut roots = Roots::new();
    for name in names {
        roots.add(&cert(name)).unwrap();
    }
    roots
}

/// A DER element.
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut value = Vec::new();
    for part in parts {
        value.extend_from_slice(part);
    }
    let mut writer = crate::Writer::new();
    writer.element(tag, &value);
    writer.bytes
}

#[test]
fn empty_roots() {
    assert!(Roots::new().is_empty());
    assert_eq!(Error::Expired.alert(), 45);
}
