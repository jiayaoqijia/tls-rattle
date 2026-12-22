// The roots of the system, which differ from machine to machine.

use crate::der::Reader;
use crate::{Certificate, Error, Roots, pem_certificates};

/// The OID of a certificate's key and the OID of its signature, for the report.
fn kinds(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut outer = Reader::new(der);
    let Ok(certificate) = outer.expect(0x30) else {
        return (vec![], vec![]);
    };
    let mut parts = Reader::new(certificate);
    let Ok(tbs) = parts.expect(0x30) else {
        return (vec![], vec![]);
    };
    let signature = parts
        .expect(0x30)
        .ok()
        .and_then(|a| Reader::new(a).expect(0x06).ok())
        .unwrap_or(&[]);
    let mut fields = Reader::new(tbs);
    fields.optional(0xa0).ok();
    for _ in 0..5 {
        let _ = fields.element();
    }
    let key = fields
        .expect(0x30)
        .ok()
        .and_then(|spki| Reader::new(spki).expect(0x30).ok())
        .map(|algorithm| {
            let mut reader = Reader::new(algorithm);
            let mut text = reader.expect(0x06).map(|o| o.to_vec()).unwrap_or_default();
            if let Ok(curve) = reader.expect(0x06) {
                text.push(b'/');
                text.extend_from_slice(curve);
            }
            text
        })
        .unwrap_or_default();
    (key, signature.to_vec())
}

#[test]
#[ignore = "reads the system's roots, which differ from machine to machine"]
fn system_roots() {
    let path = "/etc/ssl/cert.pem";
    let text = std::fs::read(path).expect("no /etc/ssl/cert.pem");
    let all = pem_certificates(&text).unwrap();
    let (roots, skipped) = Roots::from_pem(&text).unwrap();
    let mut parsed = 0usize;
    let mut by_kind: std::collections::BTreeMap<String, usize> = Default::default();
    for der in &all {
        match Certificate::parse(der) {
            Ok(_) => parsed += 1,
            Err(error) => {
                let (key, signature) = kinds(der);
                let kind = format!("{error:?} key {key:02x?} signature {signature:02x?}");
                *by_kind.entry(kind).or_default() += 1;
                if error != Error::Unsupported {
                    let subject = match crate::certificate::parse_anchor(der) {
                        Ok((subject, _)) => String::from_utf8_lossy(&subject).into_owned(),
                        Err(_) => String::new(),
                    };
                    println!("  {error:?}: {subject:?}");
                }
            }
        }
    }
    println!("{path}: {} certificates", all.len());
    println!("Certificate::parse: {parsed} read");
    for (kind, count) in &by_kind {
        println!("  not read, {count}: {kind}");
    }
    println!("Roots::from_pem: {} roots, {skipped} skipped", roots.len());
    assert_eq!(roots.len() + skipped, all.len());
    assert!(roots.len() > 100);
}
