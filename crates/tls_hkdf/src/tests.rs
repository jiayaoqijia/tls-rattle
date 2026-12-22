// The test cases of RFC 5869, appendix A.1 to A.3, and lengths around the limit.

use crate::*;

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// IKM, salt, info, PRK and OKM.
const SHA256_CASES: [[&str; 5]; 3] = [
    // A.1
    [
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    ],
    // A.2
    [
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
         404142434445464748494a4b4c4d4e4f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
         808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
         d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
         f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
         59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
         cc30c58179ec3e87c14c01d5c1f3434f1d87",
    ],
    // A.3
    [
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "",
        "",
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    ],
];

#[test]
fn rfc_5869() {
    for case in SHA256_CASES {
        let (ikm, salt, info) = (bytes(case[0]), bytes(case[1]), bytes(case[2]));
        let prk = HKDF_SHA256_Extract(&salt, &ikm);
        assert_eq!(hex(&prk), case[3]);
        let mut okm = vec![0; case[4].len() / 2];
        assert_eq!(HKDF_SHA256_Expand(&prk, &info, &mut okm), 1);
        assert_eq!(hex(&okm), case[4]);
        let mut again = vec![0; okm.len()];
        assert_eq!(HKDF_SHA256(&salt, &ikm, &info, &mut again), 1);
        assert_eq!(again, okm);
    }
}

/// The inputs of A.1 with SHA-384 and 100 bytes. The values were computed with Python's
/// `hmac` and `hashlib`, which are another implementation.
#[test]
fn sha384() {
    let case = SHA256_CASES[0];
    let (ikm, salt, info) = (bytes(case[0]), bytes(case[1]), bytes(case[2]));
    let prk = HKDF_SHA384_Extract(&salt, &ikm);
    assert_eq!(
        hex(&prk),
        "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8de\
         c70ee9a7e1f3e293ef68eceb072a5ade"
    );
    let mut okm = vec![0; 100];
    assert_eq!(HKDF_SHA384_Expand(&prk, &info, &mut okm), 1);
    assert_eq!(
        hex(&okm),
        "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7\
         48b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6\
         8c6ce5d56116a52005b3f122b88b39b7251fcd6c44d3ef25f20ed96802bf1b2c\
         1d98bf74"
    );
}

#[test]
fn at_most_255_blocks() {
    let prk = [7; 48];
    let mut okm = vec![0; 255 * 32];
    assert_eq!(HKDF_SHA256_Expand(&prk[..32], b"", &mut okm), 1);
    let mut okm = vec![0; 255 * 32 + 1];
    assert_eq!(HKDF_SHA256_Expand(&prk[..32], b"", &mut okm), 0);
    assert_eq!(okm, vec![0; 255 * 32 + 1]);
    let mut okm = vec![0; 255 * 48];
    assert_eq!(HKDF_SHA384_Expand(&prk, b"", &mut okm), 1);
    let mut okm = vec![0; 255 * 48 + 1];
    assert_eq!(HKDF_SHA384_Expand(&prk, b"", &mut okm), 0);
    let mut empty: [u8; 0] = [];
    assert_eq!(HKDF_SHA512_Expand(&prk, b"", &mut empty), 1);
}
