// Chains of the vectors. The checks of the leaf alone come before any signature; the
// rest need `tls_signatures` to check signatures.

use super::{NOW, cert, roots, tlv};
use crate::certificate::oid;
use crate::{
    Certificate, Error, Extension, Params, Roots, ServerName, Usage, check_self_signed,
    self_signed, verify_chain,
};
use tls_signatures::SigningKey;

fn chain(names: &[&str]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for name in names {
        all.push(cert(name));
    }
    all
}

fn web_roots() -> Roots {
    roots(&["root", "root-rsa", "root-ed25519"])
}

fn server(names: &[&str], host: &str) -> Result<(), Error> {
    let name = ServerName::parse(host).unwrap();
    verify_chain(&chain(names), &web_roots(), Usage::Server, Some(&name), NOW)
}

fn client(names: &[&str]) -> Result<(), Error> {
    verify_chain(&chain(names), &web_roots(), Usage::Client, None, NOW)
}

/// What is checked before any signature.
#[test]
fn leaf_alone() {
    assert_eq!(server(&[], "server.example"), Err(Error::Empty));
    assert_eq!(
        server(&["leaf-p256", "inter"], "other.example"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["leaf-p256", "inter"], "example"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["leaf-p256", "inter"], "192.0.2.1"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["wildcard", "inter"], "wild.example"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["wildcard", "inter"], "a.b.wild.example"),
        Err(Error::WrongName)
    );
    assert_eq!(server(&["ip", "inter"], "192.0.2.2"), Err(Error::WrongName));
    assert_eq!(
        server(&["ip", "inter"], "2001:db8::2"),
        Err(Error::WrongName)
    );
    // No fallback to the common name.
    assert_eq!(
        server(&["cn-only", "inter"], "cn-only"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["expired", "inter"], "server.example"),
        Err(Error::Expired)
    );
    assert_eq!(
        server(&["not-yet-valid", "inter"], "server.example"),
        Err(Error::NotYetValid)
    );
    assert_eq!(
        server(&["unknown-critical", "inter"], "server.example"),
        Err(Error::Unsupported)
    );
    assert_eq!(
        server(&["code-signing", "inter"], "server.example"),
        Err(Error::WrongUse)
    );
    assert_eq!(
        server(&["any-eku", "inter"], "server.example"),
        Err(Error::WrongUse)
    );
    assert_eq!(
        server(&["client", "inter"], "client.example"),
        Err(Error::WrongUse)
    );
    assert_eq!(client(&["leaf-p256", "inter"]), Err(Error::WrongUse));
    assert_eq!(
        server(&["ca-leaf", "inter"], "server.example"),
        Err(Error::WrongUse)
    );
    assert_eq!(
        server(&["no-digital-signature", "inter"], "server.example"),
        Err(Error::WrongUse)
    );
    assert_eq!(
        server(&["leaf-pss-key"], "server.example"),
        Err(Error::Unsupported)
    );
    // The time is checked at both ends.
    let leaf = Certificate::parse(&cert("leaf-p256")).unwrap();
    let names = chain(&["leaf-p256", "inter"]);
    let roots = web_roots();
    let host = ServerName::parse("server.example").unwrap();
    let at = |now| verify_chain(&names, &roots, Usage::Server, Some(&host), now);
    assert_eq!(at(leaf.not_before - 1), Err(Error::NotYetValid));
    assert_eq!(at(leaf.not_after + 1), Err(Error::Expired));
    assert_eq!(
        check_self_signed(&leaf, leaf.not_after + 1),
        Err(Error::Expired)
    );
    assert_eq!(check_self_signed(&leaf, 0), Err(Error::NotYetValid));
}

/// Errors that need a working signature check to be reached, or to be told apart.
#[test]
fn chain_errors() {
    assert_eq!(
        server(&["unknown-root"], "server.example"),
        Err(Error::UnknownIssuer)
    );
    assert_eq!(
        server(&["leaf-p256"], "server.example"),
        Err(Error::UnknownIssuer)
    );
    assert_eq!(
        server(&["fake-signed"], "server.example"),
        Err(Error::BadSignature)
    );
    assert_eq!(
        server(&["under-no-bc", "inter-no-bc"], "server.example"),
        Err(Error::NotCa)
    );
    assert_eq!(
        server(&["under-no-sign", "inter-no-sign"], "server.example"),
        Err(Error::NotCa)
    );
    assert_eq!(
        server(
            &["under-client-only", "inter-client-only"],
            "server.example"
        ),
        Err(Error::WrongUse)
    );
    assert_eq!(
        server(&["under-expired", "inter-expired"], "server.example"),
        Err(Error::Expired)
    );
    assert_eq!(
        server(&["under-deep", "inter-deep", "inter"], "server.example"),
        Err(Error::TooLong)
    );
    assert_eq!(
        server(&["nc-outside", "inter-nc"], "other.example"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["nc-excluded", "inter-nc"], "bad.allowed.example"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["nc-ip-outside", "inter-nc"], "ok.allowed.example"),
        Err(Error::WrongName)
    );
    assert_eq!(
        server(&["nc-dir", "inter-nc-dir"], "ok.allowed.example"),
        Err(Error::Unsupported)
    );
    // A leaf that a root signed is no intermediate.
    assert_eq!(
        server(&["leaf-p256", "leaf-p384"], "server.example"),
        Err(Error::UnknownIssuer)
    );
    // An intermediate signed by a root that isn't trusted.
    let only_rsa = roots(&["root-rsa"]);
    let name = ServerName::parse("server.example").unwrap();
    assert_eq!(
        verify_chain(
            &chain(&["leaf-p256", "inter"]),
            &only_rsa,
            Usage::Server,
            Some(&name),
            NOW
        ),
        Err(Error::UnknownIssuer)
    );
    // A signature changed.
    let mut changed = chain(&["leaf-p256", "inter"]);
    let last = changed[0].len() - 3;
    changed[0][last] ^= 1;
    assert_eq!(
        verify_chain(&changed, &web_roots(), Usage::Server, Some(&name), NOW),
        Err(Error::BadSignature)
    );
}

#[test]
fn chains() {
    for leaf in ["leaf-p256", "leaf-p384"] {
        assert_eq!(server(&[leaf, "inter"], "server.example"), Ok(()), "{leaf}");
        assert_eq!(
            server(&[leaf, "inter"], "WWW.Server.Example."),
            Ok(()),
            "{leaf}"
        );
    }
    for leaf in [
        "leaf-ed25519",
        "leaf-rsa",
        "leaf-rsa-sha384",
        "leaf-rsa-sha512",
        "leaf-pss-sha256",
        "leaf-pss-sha384",
        "leaf-pss-sha512",
    ] {
        assert_eq!(server(&[leaf], "server.example"), Ok(()), "{leaf}");
    }
    assert_eq!(client(&["client", "inter"]), Ok(()));
    assert_eq!(client(&["both", "inter"]), Ok(()));
    assert_eq!(server(&["both", "inter"], "both.example"), Ok(()));
    assert_eq!(server(&["wildcard", "inter"], "a.wild.example"), Ok(()));
    assert_eq!(server(&["ip", "inter"], "192.0.2.1"), Ok(()));
    assert_eq!(server(&["ip", "inter"], "[2001:db8::1]"), Ok(()));
    assert_eq!(server(&["nc-ok", "inter-nc"], "ok.allowed.example"), Ok(()));
    // The other certificates in any order, with some that aren't needed, the root too.
    assert_eq!(
        server(
            &[
                "leaf-p256",
                "inter-no-bc",
                "root-rsa",
                "leaf-p384",
                "root",
                "inter",
                "inter-nc"
            ],
            "server.example"
        ),
        Ok(())
    );
    // Many copies of the one that is needed.
    let mut names = vec!["leaf-p256"];
    names.extend_from_slice(&["inter"; 20]);
    assert_eq!(server(&names, "server.example"), Ok(()));
    // A CA as the leaf.
    assert_eq!(
        verify_chain(
            &chain(&["inter"]),
            &roots(&["root"]),
            Usage::Client,
            None,
            NOW
        ),
        Err(Error::WrongUse)
    );
    // With the intermediate as a root.
    assert_eq!(
        verify_chain(
            &chain(&["leaf-p256"]),
            &roots(&["inter"]),
            Usage::Server,
            None,
            NOW
        ),
        Ok(())
    );
    // A root that a fake one shadows by name is still found.
    assert_eq!(
        verify_chain(
            &chain(&["leaf-p256", "inter"]),
            &roots(&["fake-root", "root"]),
            Usage::Server,
            None,
            NOW
        ),
        Ok(())
    );
}

#[test]
fn self_signed_vectors() {
    for name in [
        "self-p256",
        "self-ed25519",
        "root",
        "root-rsa",
        "root-ed25519",
    ] {
        let certificate = Certificate::parse(&cert(name)).unwrap();
        assert_eq!(check_self_signed(&certificate, NOW), Ok(()), "{name}");
    }
    // Not signed by its own key.
    let leaf = Certificate::parse(&cert("leaf-p256")).unwrap();
    assert_eq!(check_self_signed(&leaf, NOW), Err(Error::BadSignature));
}

/// Many certificates of one name that sign each other, which a search could try in all
/// orders. It must end soon, with an error.
#[test]
fn many_candidates() {
    let mut names = vec!["fake-signed"];
    for _ in 0..30 {
        names.push("root");
        names.push("fake-root");
    }
    let only_other = roots(&["other-root"]);
    let name = ServerName::parse("server.example").unwrap();
    let found = verify_chain(&chain(&names), &only_other, Usage::Server, Some(&name), NOW);
    assert!(found.is_err());
}

/// A certificate of the name "x" that signs itself, with these dNSNames and extensions.
fn of_x(key: &SigningKey, dns_names: Vec<String>, extensions: Vec<Extension>) -> Vec<u8> {
    let params = Params {
        serial: vec![1],
        not_before: NOW - 86_400,
        not_after: NOW + 86_400,
        common_name: "x".to_string(),
        dns_names,
        extensions,
    };
    self_signed(key, &params, &[3; 32])
}

/// basicConstraints of a CA, and nameConstraints that permit these dNSNames.
fn constrained_ca(permitted: &[&[u8]]) -> Vec<Extension> {
    let mut subtrees = Vec::new();
    for name in permitted {
        subtrees.extend_from_slice(&tlv(0x30, &[&tlv(0x82, &[name])]));
    }
    vec![
        Extension {
            oid: oid::BASIC_CONSTRAINTS.to_vec(),
            critical: true,
            value: tlv(0x30, &[&[0x01, 0x01, 0xff]]),
        },
        Extension {
            oid: oid::NAME_CONSTRAINTS.to_vec(),
            critical: true,
            value: tlv(0x30, &[&tlv(0xa0, &[&subtrees])]),
        },
    ]
}

/// Name constraints are checked before any signature, so certificates that nobody
/// trusts could ask for billions of comparisons of names with them. Here each issuer
/// would take about 400,000 before it fails on the last name, and the search stops at
/// 250,000 in all.
#[test]
fn costly_name_constraints() {
    let key = SigningKey::Ed25519([0x24; 32]);
    let mut names = vec!["server.example".to_string()];
    for _ in 0..2000 {
        names.push("a".to_string());
    }
    names.push("b".to_string());
    let mut permitted: Vec<&[u8]> = vec![b"a"; 201];
    permitted[0] = b"server.example";
    let issuer = of_x(&key, Vec::new(), constrained_ca(&permitted));
    let mut all = vec![of_x(&key, names, Vec::new())];
    for _ in 0..4 {
        all.push(issuer.clone());
    }
    let name = ServerName::parse("server.example").unwrap();
    let found = verify_chain(&all, &Roots::new(), Usage::Server, Some(&name), NOW);
    assert_eq!(found, Err(Error::TooLong));

    // With fewer names, the constraints are checked as before.
    let mut names = vec!["server.example".to_string()];
    for _ in 0..20 {
        names.push("a".to_string());
    }
    names.push("b".to_string());
    all[0] = of_x(&key, names, Vec::new());
    let found = verify_chain(&all, &Roots::new(), Usage::Server, Some(&name), NOW);
    assert_eq!(found, Err(Error::WrongName));
}
