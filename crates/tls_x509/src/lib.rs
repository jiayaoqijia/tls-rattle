// Certificates of X.509 (RFC 5280) as the web uses them: reading them from DER and PEM,
// checking a chain up to a trusted root, with names (RFC 9525), times and uses, and making
// a self-signed certificate of one's own.

mod certificate;
mod der;
mod error;
mod make;
mod name;
mod pem;
mod roots;
mod time;
mod verify;

pub use certificate::{Certificate, Extension};
pub use der::{Reader, Writer};
pub use error::Error;
pub use make::{Params, public_key_info, self_signed};
pub use name::ServerName;
pub use pem::{pem_blocks, pem_certificates, pem_private_key};
pub use roots::{Anchor, Roots};
pub use verify::{Usage, check_self_signed, verify_chain};

#[cfg(test)]
mod tests;
