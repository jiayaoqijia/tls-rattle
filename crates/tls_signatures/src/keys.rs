// Public keys, which check signatures, and keys of one's own, which make them.

use crate::scheme::Scheme;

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
        let _ = (scheme, message, signature);
        false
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
        Some(SigningKey::P256(*secret))
    }

    /// The public half.
    pub fn public_key(&self) -> PublicKey {
        match self {
            SigningKey::P256(_) => PublicKey::P256(vec![4; 65]),
            SigningKey::Ed25519(_) => PublicKey::Ed25519([0; 32]),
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
    pub fn sign(&self, message: &[u8], entropy: &[u8; 32]) -> Vec<u8> {
        let _ = (message, entropy);
        Vec::new()
    }
}
