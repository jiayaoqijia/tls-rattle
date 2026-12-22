// The examples of FIPS 197: appendix B, and C.1 to C.3 for each size of key.

use crate::*;

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn block(text: &str) -> [u8; 16] {
    bytes(text).try_into().unwrap()
}

/// Key, plaintext and ciphertext.
const CASES: [[&str; 3]; 4] = [
    // Appendix B
    [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "3243f6a8885a308d313198a2e0370734",
        "3925841d02dc09fbdc118597196a0b32",
    ],
    // C.1, AES-128
    [
        "000102030405060708090a0b0c0d0e0f",
        "00112233445566778899aabbccddeeff",
        "69c4e0d86a7b0430d8cdb78070b4c55a",
    ],
    // C.2, AES-192
    [
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        "00112233445566778899aabbccddeeff",
        "dda97ca4864cdfe06eaf70a0ec0d7191",
    ],
    // C.3, AES-256
    [
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00112233445566778899aabbccddeeff",
        "8ea2b7ca516745bfeafc49904b496089",
    ],
];

#[test]
fn fips_197() {
    for case in CASES {
        let user = bytes(case[0]);
        let mut key = AES_KEY::new();
        assert_eq!(AES_set_encrypt_key(&user, 8 * user.len(), &mut key), 0);
        assert_eq!(key.rounds, user.len() / 4 + 6);
        assert_eq!(AES_encrypt(&block(case[1]), &key), block(case[2]));
        let mut back = AES_KEY::new();
        assert_eq!(AES_set_decrypt_key(&user, 8 * user.len(), &mut back), 0);
        assert_eq!(AES_decrypt(&block(case[2]), &back), block(case[1]));
    }
}

/// The last words of the schedule in appendix A.1 and A.3.
#[test]
fn schedules() {
    let mut key = AES_KEY::new();
    AES_set_encrypt_key(&bytes(CASES[0][0]), 128, &mut key);
    assert_eq!(key.rd_key[20], 0xd014f9a8c9ee2589);
    assert_eq!(key.rd_key[21], 0xe13f0cc8b6630ca6);
    let user = bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    AES_set_encrypt_key(&user, 256, &mut key);
    assert_eq!(key.rd_key[28], 0xfe4890d1e6188d0b);
    assert_eq!(key.rd_key[29], 0x046df344706c631e);
}

#[test]
fn wrong_sizes() {
    let mut key = AES_KEY::new();
    assert_eq!(AES_set_encrypt_key(&[0; 16], 64, &mut key), -2);
    assert_eq!(AES_set_encrypt_key(&[0; 15], 128, &mut key), -2);
    assert_eq!(AES_set_encrypt_key(&[0; 32], 192, &mut key), -2);
    assert_eq!(key.rounds, 0);
}
