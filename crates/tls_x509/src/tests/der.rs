use crate::Error;
use crate::der::{self, Reader, Writer};

#[test]
fn reads_elements() {
    let bytes = [0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0xaa, 0x05, 0x00];
    let mut reader = Reader::new(&bytes);
    let (tag, value) = reader.element().unwrap();
    assert_eq!(tag, 0x30);
    assert_eq!(value, &[0x02, 0x01, 0x05, 0x04, 0x01, 0xaa]);
    let mut inner = Reader::new(value);
    assert_eq!(inner.peek(), Some(0x02));
    assert_eq!(inner.optional(0x04).unwrap(), None);
    assert_eq!(inner.expect(0x02).unwrap(), &[0x05]);
    assert_eq!(inner.optional(0x04).unwrap(), Some(&[0xaa][..]));
    assert!(inner.is_done());
    assert_eq!(reader.expect(0x02), Err(Error::Malformed));
    // A failed read reads nothing.
    assert_eq!(reader.expect_whole(0x05).unwrap(), &[0x05, 0x00]);
    assert!(reader.is_done());
    assert_eq!(reader.peek(), None);
    assert_eq!(reader.element(), Err(Error::Malformed));
}

#[test]
fn long_lengths() {
    for length in [0usize, 1, 127, 128, 255, 256, 65535, 65536, 1 << 20] {
        let value = vec![0x5a; length];
        let mut writer = Writer::new();
        writer.element(0x04, &value);
        let header = writer.bytes.len() - length;
        let expected = match length {
            0..=127 => 2,
            128..=255 => 3,
            256..=65535 => 4,
            _ => 5,
        };
        assert_eq!(header, expected, "{length}");
        let mut reader = Reader::new(&writer.bytes);
        assert_eq!(reader.expect(0x04).unwrap(), value.as_slice());
        assert!(reader.is_done());
    }
}

#[test]
fn refuses_bad_lengths() {
    let bad: [&[u8]; 12] = [
        // Indefinite.
        &[0x30, 0x80, 0x00, 0x00],
        // Long form for a short length.
        &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5],
        // A leading zero in the length.
        &[0x04, 0x82, 0x00, 0x80],
        // Five bytes of length.
        &[0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00],
        // 0xff: 127 bytes of length.
        &[0x04, 0xff],
        // Longer than what's there.
        &[0x04, 0x03, 0x01, 0x02],
        &[0x04, 0x81, 0x80, 0x00],
        // A header cut off.
        &[0x04],
        &[0x04, 0x82, 0x01],
        &[],
        // A tag of more bytes.
        &[0x1f, 0x81, 0x01, 0x00],
        &[0x3f, 0x01, 0x00],
    ];
    for bytes in bad {
        let mut reader = Reader::new(bytes);
        assert_eq!(reader.element(), Err(Error::Malformed), "{bytes:02x?}");
    }
}

#[test]
fn nested_writing() {
    let mut inner = Writer::new();
    inner.unsigned(&[0x00, 0x00, 0x80]);
    inner.unsigned(&[]);
    inner.unsigned(&[0x7f]);
    inner.element(der::NULL, &[]);
    let mut outer = Writer::new();
    outer.element(der::SEQUENCE, &inner.bytes);
    outer.raw(&[0x05, 0x00]);
    assert_eq!(
        outer.bytes,
        [
            0x30, 0x0c, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x00, 0x02, 0x01, 0x7f, 0x05, 0x00,
            0x05, 0x00
        ]
    );
}

#[test]
fn integers() {
    assert_eq!(der::unsigned(&[0x00]).unwrap(), &[0x00]);
    assert_eq!(der::unsigned(&[0x00, 0x80]).unwrap(), &[0x80]);
    assert_eq!(der::unsigned(&[0x7f, 0x00]).unwrap(), &[0x7f, 0x00]);
    assert_eq!(der::unsigned(&[0x00, 0x7f]), Err(Error::Malformed));
    assert_eq!(der::unsigned(&[0x80]), Err(Error::Malformed));
    assert_eq!(der::unsigned(&[]), Err(Error::Malformed));
    assert!(der::is_minimal_integer(&[0xff]));
    assert!(!der::is_minimal_integer(&[0xff, 0x80]));
    assert!(der::is_minimal_integer(&[0xff, 0x7f]));
    assert!(!der::is_minimal_integer(&[]));
    assert_eq!(der::small_unsigned(&[0x01, 0x00]).unwrap(), 256);
    assert_eq!(
        der::small_unsigned(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::Unsupported)
    );
    assert_eq!(der::whole_bits(&[0x00, 0xaa]).unwrap(), &[0xaa]);
    assert_eq!(der::whole_bits(&[0x01, 0xaa]), Err(Error::Malformed));
    assert_eq!(der::whole_bits(&[]), Err(Error::Malformed));
}

#[test]
fn times() {
    use crate::time;
    assert_eq!(time::read(der::UTC_TIME, b"700101000000Z").unwrap(), 0);
    assert_eq!(
        time::read(der::UTC_TIME, b"260601000000Z").unwrap(),
        super::NOW
    );
    assert_eq!(
        time::read(der::GENERALIZED_TIME, b"20260601000000Z").unwrap(),
        super::NOW
    );
    // 50 to 99 are 19xx: before 1970 is 0.
    assert_eq!(time::read(der::UTC_TIME, b"500101000000Z").unwrap(), 0);
    assert_eq!(
        time::read(der::UTC_TIME, b"491231235959Z").unwrap(),
        2_524_607_999
    );
    assert_eq!(
        time::read(der::GENERALIZED_TIME, b"20000229120000Z").unwrap(),
        951_825_600
    );
    assert_eq!(
        time::read(der::GENERALIZED_TIME, b"99991231235959Z").unwrap(),
        253_402_300_799
    );
    let bad: [(u8, &[u8]); 10] = [
        (der::UTC_TIME, b"2606010000Z"),
        (der::UTC_TIME, b"260601000000"),
        (der::UTC_TIME, b"260601000000+0100"),
        (der::UTC_TIME, b"261301000000Z"),
        (der::UTC_TIME, b"260230000000Z"),
        (der::UTC_TIME, b"230229000000Z"),
        (der::UTC_TIME, b"260601240000Z"),
        (der::UTC_TIME, b"26060100006 Z"),
        (der::GENERALIZED_TIME, b"20260601000000.5Z"),
        (der::OCTET_STRING, b"260601000000Z"),
    ];
    for (tag, text) in bad {
        assert_eq!(time::read(tag, text), Err(Error::Malformed), "{:?}", text);
    }
    assert!(time::read(der::UTC_TIME, b"240229000000Z").is_ok());
    // Back and forth.
    let mut t = 0u64;
    while t < 253_402_300_800 {
        let (y, mo, d, h, mi, s) = time::civil(t);
        assert_eq!(time::seconds(y, mo, d, h, mi, s), t, "{t}");
        t += 86_400 * 37 + 3_661;
    }
    assert_eq!(time::civil(u64::MAX), (9999, 12, 31, 23, 59, 59));
    assert_eq!(time::civil(253_402_300_800), (9999, 12, 31, 23, 59, 59));
    assert_eq!(time::civil(951_825_600), (2000, 2, 29, 12, 0, 0));
}
