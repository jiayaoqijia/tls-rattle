// The hashes that the schemes use, and HMAC-SHA256 (RFC 2104) for the nonces of RFC 6979.

use tls_sha256::{SHA256_CTX, SHA256_Final, SHA256_Init, SHA256_Update};
use tls_sha512::{SHA384_Init, SHA512_CTX, SHA512_Final, SHA512_Init, SHA512_Update};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

enum State {
    Short(SHA256_CTX),
    Long(SHA512_CTX),
}

impl Hash {
    /// The length of a digest, in bytes.
    pub fn size(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    /// The digest of the parts, one after the other.
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        let mut state = match self {
            Hash::Sha256 => State::Short(SHA256_Init()),
            Hash::Sha384 => State::Long(SHA384_Init()),
            Hash::Sha512 => State::Long(SHA512_Init()),
        };
        for part in parts {
            match &mut state {
                State::Short(c) => SHA256_Update(c, part),
                State::Long(c) => SHA512_Update(c, part),
            }
        }
        let mut out = Vec::new();
        match &state {
            State::Short(c) => out.extend_from_slice(&SHA256_Final(c)),
            State::Long(c) => {
                let whole = SHA512_Final(c);
                let size = self.size();
                let mut i = 0;
                while i < size && i < 64 {
                    out.push(whole[i]);
                    i += 1;
                }
            }
        }
        out
    }
}

/// HMAC-SHA256 of the parts, one after the other.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let mut c = SHA256_Init();
        SHA256_Update(&mut c, key);
        let short = SHA256_Final(&c);
        for i in 0..32 {
            block[i] = short[i];
        }
    } else {
        let mut i = 0;
        while i < 64 {
            if let Some(b) = key.get(i) {
                block[i] = *b;
            }
            i += 1;
        }
    }
    let mut inner_pad = [0u8; 64];
    let mut outer_pad = [0u8; 64];
    for i in 0..64 {
        inner_pad[i] = block[i] ^ 0x36;
        outer_pad[i] = block[i] ^ 0x5c;
    }
    let mut inner = SHA256_Init();
    SHA256_Update(&mut inner, &inner_pad);
    for part in parts {
        SHA256_Update(&mut inner, part);
    }
    let inner_digest = SHA256_Final(&inner);
    let mut outer = SHA256_Init();
    SHA256_Update(&mut outer, &outer_pad);
    SHA256_Update(&mut outer, &inner_digest);
    SHA256_Final(&outer)
}
