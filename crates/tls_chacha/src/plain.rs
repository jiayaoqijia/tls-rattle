// The stream cipher ChaCha20 of RFC 8439, section 2.3 and 2.4, for Cargo's builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it.

#![allow(non_snake_case)]

/// "expand 32-byte k"
const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn le(bytes: &[u8], word: usize) -> u32 {
    let at = 4 * word;
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The block of the key stream with the number `counter`.
pub fn chacha20_block(key: &[u8; 32], counter: u32, iv: &[u8; 12]) -> [u8; 64] {
    let mut start = [0u32; 16];
    start[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        start[4 + i] = le(key, i);
    }
    start[12] = counter;
    for i in 0..3 {
        start[13 + i] = le(iv, i);
    }
    let mut s = start;
    for _ in 0..10 {
        quarter_round(&mut s, 0, 4, 8, 12);
        quarter_round(&mut s, 1, 5, 9, 13);
        quarter_round(&mut s, 2, 6, 10, 14);
        quarter_round(&mut s, 3, 7, 11, 15);
        quarter_round(&mut s, 0, 5, 10, 15);
        quarter_round(&mut s, 1, 6, 11, 12);
        quarter_round(&mut s, 2, 7, 8, 13);
        quarter_round(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(start[i]).to_le_bytes());
    }
    out
}

/// Encrypts or decrypts `text` in place, from the block `counter` on. The block number
/// wraps after 2^32 - 1, where `lib.rt` asks that the text end.
pub fn ChaCha20_ctr32(text: &mut [u8], key: &[u8; 32], counter: u32, iv: &[u8; 12]) {
    let mut number = counter;
    for piece in text.chunks_mut(64) {
        let stream = chacha20_block(key, number, iv);
        for (byte, pad) in piece.iter_mut().zip(stream) {
            *byte ^= pad;
        }
        number = number.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests;
