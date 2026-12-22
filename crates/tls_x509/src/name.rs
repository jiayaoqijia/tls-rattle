// The name of a server that a client expects, a DNS name or an IP address (RFC 9525).

/// The name of a server that a client expects.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ServerName {
    /// A DNS name in ASCII, in lower case, without a dot at the end
    Dns(String),
    /// An IPv4 address of 4 bytes, or IPv6 of 16
    Ip(Vec<u8>),
}

impl ServerName {
    /// Reads a host as a URL has it: a DNS name, an IPv4 address, or an IPv6 address in
    /// brackets or without.
    pub fn parse(host: &str) -> Option<ServerName> {
        let _ = host;
        None
    }

    /// The name to send in the ClientHello's server_name, which has no IP addresses.
    pub fn sni(&self) -> Option<&str> {
        match self {
            ServerName::Dns(name) => Some(name.as_str()),
            ServerName::Ip(_) => None,
        }
    }
}
