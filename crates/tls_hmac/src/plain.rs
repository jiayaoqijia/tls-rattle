// HMAC with SHA-224, SHA-256, SHA-384 and SHA-512 (FIPS 198-1, RFC 2104), for Cargo's
// builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it.

#![allow(non_snake_case, non_camel_case_types)]

use tls_sha256::{
    SHA224, SHA224_Init, SHA256, SHA256_CTX, SHA256_Final, SHA256_Init, SHA256_Update,
};
use tls_sha512::{
    SHA384, SHA384_Init, SHA512, SHA512_CTX, SHA512_Final, SHA512_Init, SHA512_Update,
};

/// A text whose MAC with SHA-224 or SHA-256 is being computed.
#[derive(Clone, Copy)]
pub struct HMAC_SHA256_CTX {
    /// The inner hash, with the text so far.
    pub md_ctx: SHA256_CTX,
    /// The inner hash after the key alone.
    pub i_ctx: SHA256_CTX,
    /// The outer hash after the key alone.
    pub o_ctx: SHA256_CTX,
}

/// A text whose MAC with SHA-384 or SHA-512 is being computed.
#[derive(Clone, Copy)]
pub struct HMAC_SHA512_CTX {
    pub md_ctx: SHA512_CTX,
    pub i_ctx: SHA512_CTX,
    pub o_ctx: SHA512_CTX,
}

/// The key, at most a block long, padded with zeros and XORed with `pad`.
fn padded<const N: usize>(key: &[u8], pad: u8) -> [u8; N] {
    let mut out = [pad; N];
    for (i, byte) in key.iter().enumerate() {
        out[i] ^= byte;
    }
    out
}

fn start256(empty: SHA256_CTX, key: &[u8]) -> HMAC_SHA256_CTX {
    let mut i_ctx = empty;
    SHA256_Update(&mut i_ctx, &padded::<64>(key, 0x36));
    let mut o_ctx = empty;
    SHA256_Update(&mut o_ctx, &padded::<64>(key, 0x5c));
    HMAC_SHA256_CTX {
        md_ctx: i_ctx,
        i_ctx,
        o_ctx,
    }
}

fn start512(empty: SHA512_CTX, key: &[u8]) -> HMAC_SHA512_CTX {
    let mut i_ctx = empty;
    SHA512_Update(&mut i_ctx, &padded::<128>(key, 0x36));
    let mut o_ctx = empty;
    SHA512_Update(&mut o_ctx, &padded::<128>(key, 0x5c));
    HMAC_SHA512_CTX {
        md_ctx: i_ctx,
        i_ctx,
        o_ctx,
    }
}

/// Sets the key of an HMAC with SHA-256. A key longer than a block is hashed first.
pub fn HMAC_SHA256_Init(key: &[u8]) -> HMAC_SHA256_CTX {
    if key.len() > 64 {
        start256(SHA256_Init(), &SHA256(key))
    } else {
        start256(SHA256_Init(), key)
    }
}

/// Sets the key of an HMAC with SHA-224.
pub fn HMAC_SHA224_Init(key: &[u8]) -> HMAC_SHA256_CTX {
    if key.len() > 64 {
        start256(SHA224_Init(), &SHA224(key))
    } else {
        start256(SHA224_Init(), key)
    }
}

/// Starts a new text with the key that is already set.
pub fn HMAC_SHA256_Init_reuse(ctx: &mut HMAC_SHA256_CTX) {
    ctx.md_ctx = ctx.i_ctx;
}

/// Appends `data` to the text.
pub fn HMAC_SHA256_Update(ctx: &mut HMAC_SHA256_CTX, data: &[u8]) {
    SHA256_Update(&mut ctx.md_ctx, data);
}

/// The MAC with SHA-256 of the text so far. The context can go on.
pub fn HMAC_SHA256_Final(ctx: &HMAC_SHA256_CTX) -> [u8; 32] {
    let inner = SHA256_Final(&ctx.md_ctx);
    let mut outer = ctx.o_ctx;
    SHA256_Update(&mut outer, &inner);
    SHA256_Final(&outer)
}

/// The MAC with SHA-224 of the text so far. The context can go on.
pub fn HMAC_SHA224_Final(ctx: &HMAC_SHA256_CTX) -> [u8; 28] {
    let inner = SHA256_Final(&ctx.md_ctx);
    let mut outer = ctx.o_ctx;
    SHA256_Update(&mut outer, &inner[..28]);
    let whole = SHA256_Final(&outer);
    let mut md = [0; 28];
    md.copy_from_slice(&whole[..28]);
    md
}

/// The MAC of `data` with SHA-256.
pub fn HMAC_SHA256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut ctx = HMAC_SHA256_Init(key);
    HMAC_SHA256_Update(&mut ctx, data);
    HMAC_SHA256_Final(&ctx)
}

/// The MAC of `data` with SHA-224.
pub fn HMAC_SHA224(key: &[u8], data: &[u8]) -> [u8; 28] {
    let mut ctx = HMAC_SHA224_Init(key);
    HMAC_SHA256_Update(&mut ctx, data);
    HMAC_SHA224_Final(&ctx)
}

/// Sets the key of an HMAC with SHA-512. A key longer than a block is hashed first.
pub fn HMAC_SHA512_Init(key: &[u8]) -> HMAC_SHA512_CTX {
    if key.len() > 128 {
        start512(SHA512_Init(), &SHA512(key))
    } else {
        start512(SHA512_Init(), key)
    }
}

/// Sets the key of an HMAC with SHA-384.
pub fn HMAC_SHA384_Init(key: &[u8]) -> HMAC_SHA512_CTX {
    if key.len() > 128 {
        start512(SHA384_Init(), &SHA384(key))
    } else {
        start512(SHA384_Init(), key)
    }
}

/// Starts a new text with the key that is already set.
pub fn HMAC_SHA512_Init_reuse(ctx: &mut HMAC_SHA512_CTX) {
    ctx.md_ctx = ctx.i_ctx;
}

/// Appends `data` to the text.
pub fn HMAC_SHA512_Update(ctx: &mut HMAC_SHA512_CTX, data: &[u8]) {
    SHA512_Update(&mut ctx.md_ctx, data);
}

/// The MAC with SHA-512 of the text so far. The context can go on.
pub fn HMAC_SHA512_Final(ctx: &HMAC_SHA512_CTX) -> [u8; 64] {
    let inner = SHA512_Final(&ctx.md_ctx);
    let mut outer = ctx.o_ctx;
    SHA512_Update(&mut outer, &inner);
    SHA512_Final(&outer)
}

/// The MAC with SHA-384 of the text so far. The context can go on.
pub fn HMAC_SHA384_Final(ctx: &HMAC_SHA512_CTX) -> [u8; 48] {
    let inner = SHA512_Final(&ctx.md_ctx);
    let mut outer = ctx.o_ctx;
    SHA512_Update(&mut outer, &inner[..48]);
    let whole = SHA512_Final(&outer);
    let mut md = [0; 48];
    md.copy_from_slice(&whole[..48]);
    md
}

/// The MAC of `data` with SHA-512.
pub fn HMAC_SHA512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut ctx = HMAC_SHA512_Init(key);
    HMAC_SHA512_Update(&mut ctx, data);
    HMAC_SHA512_Final(&ctx)
}

/// The MAC of `data` with SHA-384.
pub fn HMAC_SHA384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut ctx = HMAC_SHA384_Init(key);
    HMAC_SHA512_Update(&mut ctx, data);
    HMAC_SHA384_Final(&ctx)
}

#[cfg(test)]
mod tests;
