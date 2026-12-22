// The key schedule of RFC 8448, section 3, the vectors of RFC 5869, RFC 8439 and of the
// specification of GCM, the masks of RFC 9001, appendix A, and round trips.

use crate::{Aead, HeaderMask, Suite, Transcript, hash, hkdf_expand_label, hkdf_extract, hmac};

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn nonce(text: &str) -> [u8; 12] {
    bytes(text).try_into().unwrap()
}

#[test]
fn codes() {
    for suite in Suite::ALL {
        assert_eq!(Suite::from_code(suite.code()), Some(suite));
    }
    assert_eq!(Suite::from_code(0x1304), None);
}

// RFC 8448, section 3: the ClientHello and the ServerHello.
const CLIENT_HELLO: &str = "\
    010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece70000\
    06130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d00\
    17001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e\
    435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603\
    020308040805080604010501060102010402050206020202002d00020101001c00024001";
const SERVER_HELLO: &str = "\
    020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e269280013\
    0100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b0\
    4e751f0f002b00020304";

fn label(suite: Suite, secret: &[u8], name: &str, context: &[u8], length: usize) -> Vec<u8> {
    hkdf_expand_label(suite, secret, name.as_bytes(), context, length).unwrap()
}

#[test]
fn rfc_8448_key_schedule() {
    let suite = Suite::Aes128Gcm;
    let early = hkdf_extract(suite, &[], &[0; 32]);
    assert_eq!(
        early,
        bytes("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
    );
    let empty = hash(suite, &[]);
    assert_eq!(
        empty,
        bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    let derived = label(suite, &early, "derived", &empty, 32);
    assert_eq!(
        derived,
        bytes("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    );
    let shared = bytes("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
    let handshake = hkdf_extract(suite, &derived, &shared);
    assert_eq!(
        handshake,
        bytes("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
    );

    let mut transcript = Transcript::new(suite);
    transcript.add(&bytes(CLIENT_HELLO));
    transcript.add(&bytes(SERVER_HELLO));
    let hello = transcript.hash();
    assert_eq!(
        hello,
        bytes("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
    );
    let client_hs = label(suite, &handshake, "c hs traffic", &hello, 32);
    assert_eq!(
        client_hs,
        bytes("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    );
    let server_hs = label(suite, &handshake, "s hs traffic", &hello, 32);
    assert_eq!(
        server_hs,
        bytes("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );
    assert_eq!(
        label(suite, &server_hs, "key", &[], 16),
        bytes("3fce516009c21727d0f2e4e86ee403bc")
    );
    assert_eq!(
        label(suite, &server_hs, "iv", &[], 12),
        bytes("5d313eb2671276ee13000b30")
    );

    let derived = label(suite, &handshake, "derived", &empty, 32);
    assert_eq!(
        derived,
        bytes("43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4")
    );
    let master = hkdf_extract(suite, &derived, &[0; 32]);
    assert_eq!(
        master,
        bytes("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")
    );
    // The hash of the messages up to the server's Finished.
    let finished = bytes("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
    assert_eq!(
        label(suite, &master, "c ap traffic", &finished, 32),
        bytes("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5")
    );
    assert_eq!(
        label(suite, &master, "s ap traffic", &finished, 32),
        bytes("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
    );
}

#[test]
fn transcript_goes_on() {
    for suite in Suite::ALL {
        let whole = [bytes(CLIENT_HELLO), bytes(SERVER_HELLO)].concat();
        let mut transcript = Transcript::new(suite);
        assert_eq!(transcript.suite(), suite);
        assert_eq!(transcript.hash(), hash(suite, &[]));
        let mut so_far = Vec::new();
        for piece in whole.chunks(37) {
            transcript.add(piece);
            so_far.extend_from_slice(piece);
            assert_eq!(transcript.hash(), hash(suite, &so_far));
        }
        let copy = transcript.clone();
        transcript.add(b"more");
        assert_eq!(copy.hash(), hash(suite, &whole));
        assert_eq!(transcript.hash().len(), suite.hash_len());
    }
}

/// SHA-384 of "abc" (FIPS 180-4) and HMAC-SHA-384 of RFC 4231, test case 2.
#[test]
fn sha384_suite() {
    let suite = Suite::Aes256Gcm;
    assert_eq!(
        hash(suite, b"abc"),
        bytes(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert_eq!(
        hmac(suite, b"Jefe", b"what do ya want for nothing?"),
        bytes(
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
             8e2240ca5e69e2c78b3239ecfab21649"
        )
    );
    assert_eq!(
        hmac(
            Suite::ChaCha20Poly1305,
            b"Jefe",
            b"what do ya want for nothing?"
        ),
        bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    assert_eq!(hkdf_extract(suite, &[], b"x").len(), 48);
    assert_eq!(
        hkdf_extract(suite, &[], b"x"),
        hkdf_extract(suite, &[0; 48], b"x")
    );
}

/// RFC 5869, appendix A.1 and A.3: the PRK here, and the OKM from it with tls_hkdf.
#[test]
fn rfc_5869() {
    let ikm = [0x0b; 22];
    let prk = hkdf_extract(Suite::Aes128Gcm, &bytes("000102030405060708090a0b0c"), &ikm);
    assert_eq!(
        prk,
        bytes("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0; 42];
    assert_eq!(
        tls_hkdf::HKDF_SHA256_Expand(&prk, &bytes("f0f1f2f3f4f5f6f7f8f9"), &mut okm),
        1
    );
    assert_eq!(
        okm.to_vec(),
        bytes(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        )
    );
    let prk = hkdf_extract(Suite::ChaCha20Poly1305, &[], &ikm);
    assert_eq!(
        prk,
        bytes("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    );
}

#[test]
fn labels_and_lengths() {
    let secret = [1; 48];
    let suite = Suite::Aes128Gcm;
    assert_eq!(
        hkdf_expand_label(suite, &secret[..32], b"key", &[], 255 * 32).map(|k| k.len()),
        Some(255 * 32)
    );
    assert!(hkdf_expand_label(suite, &secret[..32], b"key", &[], 255 * 32 + 1).is_none());
    assert!(hkdf_expand_label(Suite::Aes256Gcm, &secret, b"key", &[], 255 * 48).is_some());
    assert!(hkdf_expand_label(Suite::Aes256Gcm, &secret, b"key", &[], 255 * 48 + 1).is_none());
    assert!(hkdf_expand_label(suite, &secret, b"", &[], 16).is_none());
    assert!(hkdf_expand_label(suite, &secret, &[b'a'; 249], &[], 16).is_some());
    assert!(hkdf_expand_label(suite, &secret, &[b'a'; 250], &[], 16).is_none());
    assert!(hkdf_expand_label(suite, &secret, b"key", &[0; 255], 16).is_some());
    assert!(hkdf_expand_label(suite, &secret, b"key", &[0; 256], 16).is_none());
    assert_eq!(
        hkdf_expand_label(suite, &secret, b"key", &[], 0),
        Some(Vec::new())
    );
}

/// The plaintext of RFC 8439, 2.8.2.
const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: \
    If I could offer you only one tip for the future, sunscreen would be it.";

#[test]
fn rfc_8439_aead() {
    let key: Vec<u8> = (0x80..0xa0).collect();
    let aead = Aead::new(Suite::ChaCha20Poly1305, &key).unwrap();
    assert_eq!(aead.suite(), Suite::ChaCha20Poly1305);
    let iv = nonce("070000004041424344454647");
    let aad = bytes("50515253c0c1c2c3c4c5c6c7");
    let mut text = SUNSCREEN.to_vec();
    assert!(aead.seal(&iv, &aad, &mut text));
    assert_eq!(
        text,
        bytes(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116\
             1ae10b594f09e26a7e902ecbd0600691"
        )
    );
    assert!(aead.open(&iv, &aad, &mut text));
    assert_eq!(text, SUNSCREEN);
}

/// Test cases 4 and 16 of the specification of GCM by McGrew and Viega, as OpenSSL's
/// test/recipes/30-test_evp_data/evpciph_aes_common.txt has them.
#[test]
fn gcm_spec() {
    let plain = bytes(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let iv = nonce("cafebabefacedbaddecaf888");
    let aad = bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let cases = [
        (
            Suite::Aes128Gcm,
            "feffe9928665731c6d6a8f9467308308",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091\
             5bc94fbc3221a5db94fae95ae7121a47",
        ),
        (
            Suite::Aes256Gcm,
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
             76fc6ece0f4e1768cddf8853bb2d551b",
        ),
    ];
    for (suite, key, sealed) in cases {
        let aead = Aead::new(suite, &bytes(key)).unwrap();
        let mut text = plain.clone();
        assert!(aead.seal(&iv, &aad, &mut text));
        assert_eq!(text, bytes(sealed));
        assert!(aead.open(&iv, &aad, &mut text));
        assert_eq!(text, plain);
    }
}

#[test]
fn round_trips_and_refusals() {
    for suite in Suite::ALL {
        let key: Vec<u8> = (0..suite.key_len() as u8).collect();
        let aead = Aead::new(suite, &key).unwrap();
        let iv = nonce("000102030405060708090a0b");
        for len in [0, 1, 15, 16, 17, 64, 255, 1000] {
            let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut text = plain.clone();
            assert!(aead.seal(&iv, b"head", &mut text));
            assert_eq!(text.len(), len + 16);
            let sealed = text.clone();

            // A flipped bit of the tag, of the text or of the additional data.
            for at in [len + 15, 0] {
                if at >= text.len() {
                    continue;
                }
                text[at] ^= 1;
                let changed = text.clone();
                assert!(!aead.open(&iv, b"head", &mut text));
                assert_eq!(text, changed);
                text[at] ^= 1;
            }
            assert!(!aead.open(&iv, b"heae", &mut text));
            assert!(!aead.open(&nonce("000102030405060708090a0c"), b"head", &mut text));
            assert_eq!(text, sealed);

            assert!(aead.open(&iv, b"head", &mut text));
            assert_eq!(text, plain);
        }
        let mut short = vec![0; 15];
        assert!(!aead.open(&iv, &[], &mut short));
        assert_eq!(short, vec![0; 15]);
        assert!(Aead::new(suite, &key[1..]).is_none());
        assert!(HeaderMask::new(suite, &[key.clone(), vec![0]].concat()).is_none());
    }
}

/// RFC 9001, appendix A.2 (AES) and A.5 (ChaCha20).
#[test]
fn header_masks() {
    let aes = HeaderMask::new(Suite::Aes128Gcm, &bytes("9f50449e04a0e810283a1e9933adedd2"));
    let sample: [u8; 16] = bytes("d1b1c98dd7689fb8ec11d242b123dc9b")
        .try_into()
        .unwrap();
    assert_eq!(aes.unwrap().mask(&sample).to_vec(), bytes("437b9aec36"));
    let chacha = HeaderMask::new(
        Suite::ChaCha20Poly1305,
        &bytes("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"),
    );
    let sample: [u8; 16] = bytes("5e5cd55c41f69080575d7999c25a5bfb")
        .try_into()
        .unwrap();
    assert_eq!(chacha.unwrap().mask(&sample).to_vec(), bytes("aefefe7d03"));
    // AES-256 is the first five bytes of the sample's encryption (FIPS 197, C.3).
    let aes256: Vec<u8> = (0..32).collect();
    let sample: [u8; 16] = bytes("00112233445566778899aabbccddeeff")
        .try_into()
        .unwrap();
    let mask = HeaderMask::new(Suite::Aes256Gcm, &aes256)
        .unwrap()
        .mask(&sample);
    assert_eq!(mask.to_vec(), bytes("8ea2b7ca51"));
}
