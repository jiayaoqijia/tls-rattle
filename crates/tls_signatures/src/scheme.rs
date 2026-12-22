// The signature schemes of RFC 8446, 4.2.3, that are here.

/// A way to sign: the algorithm, its curve or padding, and the hash.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    Ed25519,
    /// RSASSA-PSS with a key of the type rsaEncryption, as TLS 1.3 signs with RSA
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
    /// RSASSA-PKCS1-v1_5, which TLS 1.3 allows only in certificates
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
}

impl Scheme {
    /// All of them, in the order that a peer is asked for them.
    pub const ALL: [Scheme; 9] = [
        Scheme::EcdsaP256Sha256,
        Scheme::Ed25519,
        Scheme::EcdsaP384Sha384,
        Scheme::RsaPssSha256,
        Scheme::RsaPssSha384,
        Scheme::RsaPssSha512,
        Scheme::RsaPkcs1Sha256,
        Scheme::RsaPkcs1Sha384,
        Scheme::RsaPkcs1Sha512,
    ];

    /// Its code in TLS.
    pub fn code(self) -> u16 {
        match self {
            Scheme::EcdsaP256Sha256 => 0x0403,
            Scheme::EcdsaP384Sha384 => 0x0503,
            Scheme::Ed25519 => 0x0807,
            Scheme::RsaPssSha256 => 0x0804,
            Scheme::RsaPssSha384 => 0x0805,
            Scheme::RsaPssSha512 => 0x0806,
            Scheme::RsaPkcs1Sha256 => 0x0401,
            Scheme::RsaPkcs1Sha384 => 0x0501,
            Scheme::RsaPkcs1Sha512 => 0x0601,
        }
    }

    /// The scheme of a code, if it is one of these.
    pub fn from_code(code: u16) -> Option<Scheme> {
        let mut i = 0;
        while i < Scheme::ALL.len() {
            if Scheme::ALL[i].code() == code {
                return Some(Scheme::ALL[i]);
            }
            i += 1;
        }
        None
    }

    /// Whether TLS 1.3 allows it in a CertificateVerify, and not only in certificates.
    pub fn is_for_handshakes(self) -> bool {
        !matches!(
            self,
            Scheme::RsaPkcs1Sha256 | Scheme::RsaPkcs1Sha384 | Scheme::RsaPkcs1Sha512
        )
    }
}
