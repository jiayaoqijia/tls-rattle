// AES-128, AES-192 and AES-256 on one block (FIPS 197), for Cargo's builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it. It
// looks bytes up in a table, so its timing may depend on the key and the data. The round
// keys are kept in `rd_key` in a layout of its own, which other code must not read.

#![allow(non_snake_case, non_camel_case_types)]

pub const AES_MAXNR: usize = 14;
pub const AES_BLOCK_SIZE: usize = 16;

/// An expanded key: round key r is `rd_key[2 * r]` and `rd_key[2 * r + 1]`, big-endian.
#[derive(Clone, Copy)]
pub struct AES_KEY {
    pub rd_key: [u64; 30],
    pub rounds: usize,
}

impl AES_KEY {
    pub fn new() -> AES_KEY {
        AES_KEY {
            rd_key: [0; 30],
            rounds: 0,
        }
    }
}

/// Times x in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1.
const fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

const fn mul(a: u8, b: u8) -> u8 {
    let mut product = 0;
    let mut a = a;
    let mut b = b;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

/// The S-box of FIPS 197, 5.1.1: the inverse in GF(2^8), then the affine map.
const fn make_sbox() -> [u8; 256] {
    let mut sbox = [0; 256];
    let mut x = 0;
    while x < 256 {
        // x^254 is the inverse of x, and 0 for 0.
        let mut inverse = 1u8;
        let mut i = 0;
        while i < 254 {
            inverse = mul(inverse, x as u8);
            i += 1;
        }
        let b = inverse;
        sbox[x] =
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        x += 1;
    }
    sbox
}

const fn invert(sbox: &[u8; 256]) -> [u8; 256] {
    let mut inverse = [0; 256];
    let mut x = 0;
    while x < 256 {
        inverse[sbox[x] as usize] = x as u8;
        x += 1;
    }
    inverse
}

const SBOX: [u8; 256] = make_sbox();
const INV_SBOX: [u8; 256] = invert(&SBOX);

fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

/// Expands `userKey`. Returns 0, or -2 if `bits` is not the size of an AES key or
/// `userKey` does not have that many bits; then `key` stays as it was.
pub fn AES_set_encrypt_key(userKey: &[u8], bits: usize, key: &mut AES_KEY) -> i32 {
    if bits != 128 && bits != 192 && bits != 256 {
        return -2;
    }
    if userKey.len() != bits / 8 {
        return -2;
    }
    let nk = bits / 32;
    let nr = nk + 6;
    let mut w = [0u32; 60];
    for i in 0..nk {
        w[i] = u32::from_be_bytes([
            userKey[4 * i],
            userKey[4 * i + 1],
            userKey[4 * i + 2],
            userKey[4 * i + 3],
        ]);
    }
    let mut rcon = 1u8;
    for i in nk..4 * (nr + 1) {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = sub_word(temp.rotate_left(8)) ^ ((rcon as u32) << 24);
            rcon = xtime(rcon);
        } else if nk > 6 && i % nk == 4 {
            temp = sub_word(temp);
        }
        w[i] = w[i - nk] ^ temp;
    }
    let mut rd_key = [0u64; 30];
    for r in 0..2 * (nr + 1) {
        rd_key[r] = ((w[2 * r] as u64) << 32) | w[2 * r + 1] as u64;
    }
    *key = AES_KEY { rd_key, rounds: nr };
    0
}

/// The same schedule, since `AES_decrypt` reads it from the end.
pub fn AES_set_decrypt_key(userKey: &[u8], bits: usize, key: &mut AES_KEY) -> i32 {
    AES_set_encrypt_key(userKey, bits, key)
}

fn add_round_key(state: &mut [u8; 16], key: &AES_KEY, round: usize) {
    let mut k = [0u8; 16];
    k[..8].copy_from_slice(&key.rd_key[2 * round].to_be_bytes());
    k[8..].copy_from_slice(&key.rd_key[2 * round + 1].to_be_bytes());
    for i in 0..16 {
        state[i] ^= k[i];
    }
}

/// SubBytes and ShiftRows. Byte `r + 4 * c` is row r of column c.
fn sub_shift(state: &mut [u8; 16]) {
    let old = *state;
    for c in 0..4 {
        for r in 0..4 {
            state[r + 4 * c] = SBOX[old[r + 4 * ((c + r) % 4)] as usize];
        }
    }
}

fn inv_shift_sub(state: &mut [u8; 16]) {
    let old = *state;
    for c in 0..4 {
        for r in 0..4 {
            state[r + 4 * ((c + r) % 4)] = INV_SBOX[old[r + 4 * c] as usize];
        }
    }
}

/// Multiplies each column by the rows of `m`, which turn by one from row to row.
fn mix(state: &mut [u8; 16], m: [u8; 4]) {
    for c in 0..4 {
        let a = [
            state[4 * c],
            state[4 * c + 1],
            state[4 * c + 2],
            state[4 * c + 3],
        ];
        for r in 0..4 {
            state[4 * c + r] = mul(m[0], a[r])
                ^ mul(m[1], a[(r + 1) % 4])
                ^ mul(m[2], a[(r + 2) % 4])
                ^ mul(m[3], a[(r + 3) % 4]);
        }
    }
}

/// Encrypts one block.
pub fn AES_encrypt(inp: &[u8; 16], key: &AES_KEY) -> [u8; 16] {
    let mut state = *inp;
    add_round_key(&mut state, key, 0);
    for round in 1..key.rounds {
        sub_shift(&mut state);
        mix(&mut state, [2, 3, 1, 1]);
        add_round_key(&mut state, key, round);
    }
    sub_shift(&mut state);
    add_round_key(&mut state, key, key.rounds);
    state
}

/// Decrypts one block.
pub fn AES_decrypt(inp: &[u8; 16], key: &AES_KEY) -> [u8; 16] {
    let mut state = *inp;
    add_round_key(&mut state, key, key.rounds);
    for round in (1..key.rounds).rev() {
        inv_shift_sub(&mut state);
        add_round_key(&mut state, key, round);
        mix(&mut state, [0x0e, 0x0b, 0x0d, 0x09]);
    }
    inv_shift_sub(&mut state);
    add_round_key(&mut state, key, 0);
    state
}

#[cfg(test)]
mod tests;
