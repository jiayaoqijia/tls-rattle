use crate::ServerName;
use crate::verify::{dns_fits, dns_within, ip_within, wildcard_meets};

fn dns(text: &str) -> Option<ServerName> {
    Some(ServerName::Dns(text.to_string()))
}

fn ip(bytes: &[u8]) -> Option<ServerName> {
    Some(ServerName::Ip(bytes.to_vec()))
}

#[test]
fn dns_names() {
    assert_eq!(ServerName::parse("Example.COM"), dns("example.com"));
    assert_eq!(ServerName::parse("example.com."), dns("example.com"));
    assert_eq!(ServerName::parse("localhost"), dns("localhost"));
    assert_eq!(ServerName::parse("a-b.c1.xn--p1ai"), dns("a-b.c1.xn--p1ai"));
    assert_eq!(ServerName::parse("1.example"), dns("1.example"));
    assert_eq!(
        ServerName::parse("example.com").unwrap().sni(),
        Some("example.com")
    );
    let label = "a".repeat(63);
    assert!(ServerName::parse(&label).is_some());
    assert!(ServerName::parse(&format!("{label}a")).is_none());
    let long = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(long.len(), 253);
    assert!(ServerName::parse(&long).is_some());
    assert!(ServerName::parse(&format!("{long}.")).is_some());
    assert!(ServerName::parse(&format!("{long}a")).is_none());
    for bad in [
        "",
        ".",
        "..",
        ".example",
        "example..com",
        "exa mple",
        "-a.example",
        "a-.example",
        "*.example",
        "ex_ample",
        "exämple",
        "example.com..",
        "a.123",
        "1.2.3",
        "1.2.3.4.5",
        "256.1.1.1",
        "01.2.3.4",
        "1.2.3.04",
    ] {
        assert_eq!(ServerName::parse(bad), None, "{bad}");
    }
}

#[test]
fn ip_addresses() {
    assert_eq!(ServerName::parse("192.0.2.1"), ip(&[192, 0, 2, 1]));
    assert_eq!(ServerName::parse("0.0.0.0"), ip(&[0, 0, 0, 0]));
    assert_eq!(ServerName::parse("255.255.255.255"), ip(&[255; 4]));
    assert_eq!(ServerName::parse("192.0.2.1").unwrap().sni(), None);
    let mut v6 = [0u8; 16];
    v6[15] = 1;
    assert_eq!(ServerName::parse("::1"), ip(&v6));
    assert_eq!(ServerName::parse("[::1]"), ip(&v6));
    assert_eq!(ServerName::parse("0:0:0:0:0:0:0:1"), ip(&v6));
    assert_eq!(ServerName::parse("::"), ip(&[0; 16]));
    let doc = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(ServerName::parse("2001:DB8::1"), ip(&doc));
    assert_eq!(ServerName::parse("2001:db8:0:0:0:0:0:1"), ip(&doc));
    let mut tail = [0u8; 16];
    tail[0] = 0x20;
    tail[1] = 0x01;
    assert_eq!(ServerName::parse("2001::"), ip(&tail));
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];
    assert_eq!(ServerName::parse("::ffff:192.0.2.1"), ip(&mapped));
    assert_eq!(ServerName::parse("[::ffff:192.0.2.1]"), ip(&mapped));
    let full = "1:2:3:4:5:6:7:8";
    let bytes = [0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8];
    assert_eq!(ServerName::parse(full), ip(&bytes));
    assert_eq!(
        ServerName::parse("1:2:3:4:5:6:1.2.3.4").unwrap(),
        ServerName::Ip(vec![0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 1, 2, 3, 4])
    );
    for bad in [
        ":",
        ":::",
        "1:2:3:4:5:6:7:8:9",
        "1:2:3:4:5:6:7",
        "1::2::3",
        "::1%eth0",
        "[::1%25eth0]",
        "12345::",
        "1:",
        ":1",
        "1::2:",
        "g::",
        "[::1",
        "::1]",
        "[]",
        "1:2:3:4:5:6:7:8::",
        "1::2:3:4:5:6:7:8",
        "::1.2.3.4:1",
        "::256.0.0.1",
        "1:2:3:4:5:6:7:1.2.3.4",
        "[192.0.2.1]",
    ] {
        assert_eq!(ServerName::parse(bad), None, "{bad}");
    }
    // Seven groups and "::" are eight.
    assert!(ServerName::parse("1:2:3:4:5:6:7::").is_some());
    assert!(ServerName::parse("::2:3:4:5:6:7:8").is_some());
}

#[test]
fn dns_matching() {
    assert!(dns_fits(b"example.com", b"example.com"));
    assert!(dns_fits(b"EXAMPLE.com", b"example.com"));
    assert!(!dns_fits(b"example.com", b"www.example.com"));
    assert!(!dns_fits(b"", b"example.com"));
    assert!(dns_fits(b"*.example.com", b"a.example.com"));
    assert!(dns_fits(b"*.EXAMPLE.com", b"a.example.com"));
    assert!(!dns_fits(b"*.example.com", b"example.com"));
    assert!(!dns_fits(b"*.example.com", b"a.b.example.com"));
    assert!(!dns_fits(b"*.com", b"example.com"));
    assert!(!dns_fits(b"a*.example.com", b"ab.example.com"));
    assert!(!dns_fits(b"*a.example.com", b"ba.example.com"));
    assert!(!dns_fits(b"a.*.example.com", b"a.b.example.com"));
    assert!(!dns_fits(b"*", b"example"));
    assert!(!dns_fits(b"*.", b"a."));
}

#[test]
fn constraints() {
    assert!(dns_within(b"example.com", b"example.com"));
    assert!(dns_within(b"a.Example.com", b"example.COM"));
    assert!(!dns_within(b"aexample.com", b"example.com"));
    assert!(!dns_within(b"com", b"example.com"));
    assert!(dns_within(b"a.example.com", b".example.com"));
    assert!(!dns_within(b"example.com", b".example.com"));
    assert!(dns_within(b"anything", b""));
    assert!(dns_within(b"*.example.com", b"example.com"));
    assert!(!dns_within(b"*.example.com", b"a.example.com"));
    assert!(wildcard_meets(b"*.example.com", b"a.example.com"));
    assert!(wildcard_meets(b"*.example.com", b"example.com"));
    assert!(!wildcard_meets(b"*.example.com", b"a.b.example.com"));
    assert!(!wildcard_meets(b"a.example.com", b"b.example.com"));
    assert!(ip_within(
        &[192, 0, 2, 7],
        &[192, 0, 2, 0, 255, 255, 255, 0]
    ));
    assert!(!ip_within(
        &[192, 0, 3, 7],
        &[192, 0, 2, 0, 255, 255, 255, 0]
    ));
    assert!(!ip_within(&[192, 0, 2, 7], &[0; 32]));
    let mut v6 = [0u8; 32];
    v6[0] = 0x20;
    v6[16] = 0xff;
    let mut address = [0u8; 16];
    address[0] = 0x20;
    address[15] = 9;
    assert!(ip_within(&address, &v6));
}
