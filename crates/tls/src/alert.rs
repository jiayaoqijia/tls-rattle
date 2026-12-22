// Alerts (RFC 8446, 6), and the errors that end a connection with one.

/// An alert's description.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Alert(pub u8);

impl Alert {
    pub const CLOSE_NOTIFY: Alert = Alert(0);
    pub const UNEXPECTED_MESSAGE: Alert = Alert(10);
    pub const BAD_RECORD_MAC: Alert = Alert(20);
    pub const RECORD_OVERFLOW: Alert = Alert(22);
    pub const HANDSHAKE_FAILURE: Alert = Alert(40);
    pub const BAD_CERTIFICATE: Alert = Alert(42);
    pub const UNSUPPORTED_CERTIFICATE: Alert = Alert(43);
    pub const CERTIFICATE_REVOKED: Alert = Alert(44);
    pub const CERTIFICATE_EXPIRED: Alert = Alert(45);
    pub const CERTIFICATE_UNKNOWN: Alert = Alert(46);
    pub const ILLEGAL_PARAMETER: Alert = Alert(47);
    pub const UNKNOWN_CA: Alert = Alert(48);
    pub const ACCESS_DENIED: Alert = Alert(49);
    pub const DECODE_ERROR: Alert = Alert(50);
    pub const DECRYPT_ERROR: Alert = Alert(51);
    pub const PROTOCOL_VERSION: Alert = Alert(70);
    pub const INSUFFICIENT_SECURITY: Alert = Alert(71);
    pub const INTERNAL_ERROR: Alert = Alert(80);
    pub const USER_CANCELED: Alert = Alert(90);
    pub const MISSING_EXTENSION: Alert = Alert(109);
    pub const UNSUPPORTED_EXTENSION: Alert = Alert(110);
    pub const UNRECOGNIZED_NAME: Alert = Alert(112);
    pub const CERTIFICATE_REQUIRED: Alert = Alert(116);
    pub const NO_APPLICATION_PROTOCOL: Alert = Alert(120);
}

/// What ended a handshake or a session.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// We found a fault, and sent the peer this alert (`Session`), or the caller is to
    /// send it (`Handshake`; QUIC sends CRYPTO_ERROR, 0x100 plus the alert).
    Local { alert: Alert, reason: &'static str },
    /// The peer sent this alert. A close_notify isn't an error: see `Session::is_closed`.
    Peer(Alert),
    /// The certificates of the peer were refused, with this reason. The alert was sent.
    Certificate(tls_x509::Error),
    /// The session was closed, by `close` or by the peer, so no more can be sent.
    Closed,
}

impl Error {
    pub fn local(alert: Alert, reason: &'static str) -> Error {
        Error::Local { alert, reason }
    }

    /// The alert that goes, or went, to the peer, if one does.
    pub fn alert(&self) -> Option<Alert> {
        match self {
            Error::Local { alert, .. } => Some(*alert),
            Error::Certificate(error) => Some(Alert(error.alert())),
            Error::Peer(_) | Error::Closed => None,
        }
    }
}
