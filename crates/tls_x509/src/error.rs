// Why a certificate, a key or a chain was refused.

/// Why a certificate, a key or a chain was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The bytes aren't DER, PEM or a certificate.
    Malformed,
    /// A key, an algorithm or a critical extension that isn't supported here.
    Unsupported,
    /// A signature in the chain doesn't hold.
    BadSignature,
    /// A certificate's time is over.
    Expired,
    /// A certificate's time hasn't come yet.
    NotYetValid,
    /// The chain leads to no trusted root.
    UnknownIssuer,
    /// The certificate isn't for this name.
    WrongName,
    /// A certificate signs others but may not, by its basic constraints or key usage.
    NotCa,
    /// A certificate's key usage or extended key usage doesn't allow this use.
    WrongUse,
    /// The chain is longer than a path length constraint allows, or too long in all, or
    /// its name constraints take too many comparisons.
    TooLong,
    /// The peer sent no certificate.
    Empty,
}

impl Error {
    /// The alert of TLS for it (RFC 8446, 6.2).
    pub fn alert(self) -> u8 {
        match self {
            Error::Malformed => 42,
            Error::Unsupported => 43,
            Error::BadSignature => 51,
            Error::Expired | Error::NotYetValid => 45,
            Error::UnknownIssuer => 48,
            Error::WrongName | Error::NotCa | Error::WrongUse | Error::TooLong => 42,
            Error::Empty => 116,
        }
    }
}
