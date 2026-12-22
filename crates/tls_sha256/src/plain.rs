// SHA-256 and SHA-224 of FIPS 180-4, for Cargo's builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it.

#![allow(non_snake_case, non_camel_case_types)]

pub const SHA256_CBLOCK: usize = 64;
pub const SHA224_DIGEST_LENGTH: usize = 28;
pub const SHA256_DIGEST_LENGTH: usize = 32;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// A message that is being hashed.
#[derive(Clone, Copy)]
pub struct SHA256_CTX {
    pub h: [u32; 8],
    pub len: u64,
    pub data: [u8; 64],
    pub num: usize,
}

/// Hashes `count` blocks of 64 bytes from `bytes` into `hash`.
pub fn sha256_block_data_order(hash: &mut [u32; 8], bytes: &[u8], count: usize) {
    for block in 0..count {
        let mut w = [0u32; 64];
        for t in 0..16 {
            let at = 64 * block + 4 * t;
            w[t] = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let mut v = *hash;
        for t in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[t])
                .wrapping_add(w[t]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for i in 0..8 {
            hash[i] = hash[i].wrapping_add(v[i]);
        }
    }
}

fn start(h: [u32; 8]) -> SHA256_CTX {
    SHA256_CTX {
        h,
        len: 0,
        data: [0; 64],
        num: 0,
    }
}

pub fn SHA256_Init() -> SHA256_CTX {
    start([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ])
}

pub fn SHA224_Init() -> SHA256_CTX {
    start([
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
        0xbefa4fa4,
    ])
}

pub fn SHA256_Update(c: &mut SHA256_CTX, data: &[u8]) {
    c.len = c.len.wrapping_add(data.len() as u64);
    let mut rest = data;
    if c.num > 0 {
        let take = (64 - c.num).min(rest.len());
        c.data[c.num..c.num + take].copy_from_slice(&rest[..take]);
        c.num += take;
        rest = &rest[take..];
        if c.num < 64 {
            return;
        }
        let block = c.data;
        sha256_block_data_order(&mut c.h, &block, 1);
        c.num = 0;
    }
    let whole = rest.len() / 64;
    sha256_block_data_order(&mut c.h, rest, whole);
    let tail = &rest[64 * whole..];
    c.data[..tail.len()].copy_from_slice(tail);
    c.num = tail.len();
}

pub fn SHA256_Final(c: &SHA256_CTX) -> [u8; 32] {
    let num = c.num;
    let mut last = [0u8; 128];
    last[..num].copy_from_slice(&c.data[..num]);
    last[num] = 0x80;
    let count = if num < 56 { 1 } else { 2 };
    last[64 * count - 8..64 * count].copy_from_slice(&c.len.wrapping_mul(8).to_be_bytes());
    let mut h = c.h;
    sha256_block_data_order(&mut h, &last, count);
    let mut md = [0u8; 32];
    for i in 0..8 {
        md[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    md
}

pub fn SHA256(data: &[u8]) -> [u8; 32] {
    let mut c = SHA256_Init();
    SHA256_Update(&mut c, data);
    SHA256_Final(&c)
}

pub fn SHA224(data: &[u8]) -> [u8; 28] {
    let mut c = SHA224_Init();
    SHA256_Update(&mut c, data);
    let whole = SHA256_Final(&c);
    let mut md = [0u8; 28];
    md.copy_from_slice(&whole[..28]);
    md
}

#[cfg(test)]
mod tests;
