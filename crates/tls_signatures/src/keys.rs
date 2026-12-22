// Public keys, which check signatures, and keys of one's own, which make them.

use crate::ecdsa;
use crate::ed25519;
use crate::field::{Limbs, from_be, is_less, is_zero};
use crate::hash::Hash;
use crate::rsa;
use crate::scheme::Scheme;
use crate::weierstrass::Curve;

/// A public key, as a certificate holds it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PublicKey {
    /// An uncompressed point of SEC 1: 0x04, then x and y, 65 bytes in all
    P256(Vec<u8>),
    /// The same on P-384, 97 bytes
    P384(Vec<u8>),
    Ed25519([u8; 32]),
    /// The modulus and the public exponent, as big-endian numbers without leading zeros
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
    },
}

impl PublicKey {
    /// Whether `signature` is one of this key's on `message` by `scheme`. A scheme that
    /// doesn't fit the key is a no. ECDSA's signatures are in DER, as TLS sends them.
    pub fn verify(&self, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool {
        match (self, scheme) {
            (PublicKey::P256(key), Scheme::EcdsaP256Sha256) => {
                let digest = Hash::Sha256.digest(&[message]);
                ecdsa::verify(&Curve::p256(), key, &digest, signature)
            }
            (PublicKey::P384(key), Scheme::EcdsaP384Sha384) => {
                let digest = Hash::Sha384.digest(&[message]);
                ecdsa::verify(&Curve::p384(), key, &digest, signature)
            }
            (PublicKey::Ed25519(key), Scheme::Ed25519) => {
                ed25519::verify(&ed25519::Curve::new(), key, message, signature)
            }
            (PublicKey::Rsa { modulus, exponent }, _) => {
                let (pss, hash) = match scheme {
                    Scheme::RsaPssSha256 => (true, Hash::Sha256),
                    Scheme::RsaPssSha384 => (true, Hash::Sha384),
                    Scheme::RsaPssSha512 => (true, Hash::Sha512),
                    Scheme::RsaPkcs1Sha256 => (false, Hash::Sha256),
                    Scheme::RsaPkcs1Sha384 => (false, Hash::Sha384),
                    Scheme::RsaPkcs1Sha512 => (false, Hash::Sha512),
                    _ => return false,
                };
                if pss {
                    rsa::verify_pss(modulus, exponent, hash, message, signature)
                } else {
                    rsa::verify_pkcs1(modulus, exponent, hash, message, signature)
                }
            }
            _ => false,
        }
    }

    /// The schemes that this key can check.
    pub fn schemes(&self) -> Vec<Scheme> {
        match self {
            PublicKey::P256(_) => vec![Scheme::EcdsaP256Sha256],
            PublicKey::P384(_) => vec![Scheme::EcdsaP384Sha384],
            PublicKey::Ed25519(_) => vec![Scheme::Ed25519],
            PublicKey::Rsa { .. } => vec![
                Scheme::RsaPssSha256,
                Scheme::RsaPssSha384,
                Scheme::RsaPssSha512,
                Scheme::RsaPkcs1Sha256,
                Scheme::RsaPkcs1Sha384,
                Scheme::RsaPkcs1Sha512,
            ],
        }
    }
}

/// A secret key of one's own. It is not `Debug`, so that it can't be printed by mistake.
///
/// **Signing with P-256 takes a time that depends on the key.** Ed25519 is the better
/// choice where others can measure that time.
#[derive(Clone)]
pub enum SigningKey {
    /// The secret scalar, big-endian, between 1 and the order of the group
    P256([u8; 32]),
    /// The seed of RFC 8032
    Ed25519([u8; 32]),
}

impl SigningKey {
    /// A P-256 key from 32 bytes, if they are a scalar between 1 and the group's order.
    pub fn p256(secret: &[u8; 32]) -> Option<SigningKey> {
        if p256_scalar(secret).is_some() {
            Some(SigningKey::P256(*secret))
        } else {
            None
        }
    }

    /// The public half. A `P256` made directly with 0 or a number of at least the
    /// order, which `p256` refuses, gets 65 zero bytes, which no signature fits.
    pub fn public_key(&self) -> PublicKey {
        match self {
            SigningKey::P256(secret) => {
                let curve = Curve::p256();
                let point = match p256_scalar(secret) {
                    Some(_) => curve.encode(&curve.mul_base(secret)),
                    None => None,
                };
                match point {
                    Some(bytes) => PublicKey::P256(bytes),
                    None => PublicKey::P256(vec![0; 65]),
                }
            }
            SigningKey::Ed25519(seed) => {
                PublicKey::Ed25519(ed25519::public_key(&ed25519::Curve::new(), seed))
            }
        }
    }

    /// The scheme that it signs with.
    pub fn scheme(&self) -> Scheme {
        match self {
            SigningKey::P256(_) => Scheme::EcdsaP256Sha256,
            SigningKey::Ed25519(_) => Scheme::Ed25519,
        }
    }

    /// Signs a message: in DER for ECDSA, and 64 bytes for Ed25519. ECDSA's nonce comes
    /// from the key, the message and `entropy`, as in RFC 6979 with added randomness
    /// (its section 3.6), so that bad entropy alone gives away nothing. Ed25519 ignores it.
    ///
    /// ECDSA's signing is not constant time (see `ecdsa.rs`). It gives an empty vector
    /// for a `P256` that `p256` would refuse, and in the case, with a chance of about
    /// 2^-500, that 16 nonces in a row don't do.
    pub fn sign(&self, message: &[u8], entropy: &[u8; 32]) -> Vec<u8> {
        match self {
            SigningKey::P256(secret) => {
                let curve = Curve::p256();
                let x = match p256_scalar(secret) {
                    Some(x) => x,
                    None => return Vec::new(),
                };
                let mut digest = [0u8; 32];
                let full = Hash::Sha256.digest(&[message]);
                for i in 0..32 {
                    if let Some(b) = full.get(i) {
                        digest[i] = *b;
                    }
                }
                match ecdsa::sign(&curve, &x, &digest, entropy) {
                    Some((r, s)) => ecdsa::encode_signature(&r, &s, 32),
                    None => Vec::new(),
                }
            }
            SigningKey::Ed25519(seed) => {
                ed25519::sign(&ed25519::Curve::new(), seed, message).to_vec()
            }
        }
    }
}

/// The scalar of a P-256 secret, if it is between 1 and the order.
fn p256_scalar(secret: &[u8; 32]) -> Option<Limbs> {
    let x = from_be(secret)?;
    let curve = Curve::p256();
    if is_zero(&x) || !is_less(&x, &curve.n.modulus) {
        return None;
    }
    Some(x)
}
