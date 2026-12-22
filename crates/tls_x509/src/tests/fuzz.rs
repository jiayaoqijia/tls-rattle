// Changed and cut certificates: nothing panics, whatever the bytes.

use super::{NOW, cert, roots};
use crate::{
    Certificate, Roots, ServerName, Usage, check_self_signed, pem_blocks, pem_private_key,
    verify_chain,
};

fn try_all(der: &[u8], context: &[Vec<u8>], roots: &Roots) {
    let name = ServerName::parse("server.example").unwrap();
    if let Ok(certificate) = Certificate::parse(der) {
        let _ = check_self_signed(&certificate, NOW);
    }
    let mut chain = vec![der.to_vec()];
    chain.extend_from_slice(context);
    let _ = verify_chain(&chain, roots, Usage::Server, Some(&name), NOW);
    // As an intermediate too.
    let mut chain = context.to_vec();
    chain.push(der.to_vec());
    let _ = verify_chain(&chain, roots, Usage::Client, None, NOW);
    let _ = Roots::new().add(der);
}

#[test]
fn flip_each_byte() {
    let roots = roots(&["root", "root-rsa"]);
    for (name, context) in [
        ("leaf-p256", "inter"),
        ("inter", "leaf-p256"),
        ("nc-ok", "inter-nc"),
        ("leaf-pss-sha384", "root-rsa"),
    ] {
        let der = cert(name);
        let context = vec![cert(context)];
        for i in 0..der.len() {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut changed = der.clone();
                changed[i] ^= mask;
                try_all(&changed, &context, &roots);
            }
        }
    }
}

#[test]
fn cut_and_grown() {
    let roots = roots(&["root"]);
    let der = cert("inter-nc");
    let context = vec![cert("nc-ok")];
    for length in 0..der.len() {
        try_all(&der[..length], &context, &roots);
        let mut grown = der.clone();
        grown.insert(length, 0);
        try_all(&grown, &context, &roots);
        let mut fewer = der.clone();
        fewer.remove(length);
        try_all(&fewer, &context, &roots);
    }
}

/// Random changes from a fixed seed, several bytes at a time.
#[test]
fn random_changes() {
    let roots = roots(&["root", "root-ed25519"]);
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for name in ["leaf-p256", "ip", "wildcard", "leaf-ed25519", "under-deep"] {
        let der = cert(name);
        for _ in 0..2000 {
            let mut changed = der.clone();
            let count = 1 + next() % 4;
            for _ in 0..count {
                let at = (next() % der.len() as u64) as usize;
                changed[at] = next() as u8;
            }
            try_all(&changed, &[cert("inter")], &roots);
        }
    }
}

#[test]
fn pem_text_changed() {
    let text = super::vector("key-p256-sec1.pem");
    for i in 0..text.len() {
        for byte in [b'-', b'\n', b'=', b'A', b':', 0u8, 0xff] {
            let mut changed = text.clone();
            changed[i] = byte;
            let _ = pem_blocks(&changed);
            let _ = pem_private_key(&changed);
        }
        let _ = pem_blocks(&text[..i]);
        let _ = pem_private_key(&text[..i]);
    }
}
