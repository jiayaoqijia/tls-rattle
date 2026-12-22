// TLS's record layer (RFC 8446, 5) around a handshake: a whole session over a stream such
// as TCP, with KeyUpdate and close_notify.

use crate::alert::{Alert, Error};
use crate::config::{ClientConfig, Entropy, ServerConfig};
use crate::handshake::Handshake;
use tls_x509::ServerName;

/// A session over a stream. Give it what came with `receive`, send what `take_output`
/// gives, write with `write` and read with `read`.
pub struct Session {
    handshake: Handshake,
    output: Vec<u8>,
    plain: Vec<u8>,
    closed: bool,
}

impl Session {
    /// A client that connects to `name`, at `now` (seconds since 1970). Its ClientHello is
    /// in the output.
    pub fn client(
        config: &ClientConfig,
        name: &ServerName,
        entropy: &Entropy,
        now: u64,
    ) -> Session {
        Session::around(Handshake::client(config, name, entropy, now))
    }

    /// A server, waiting for a ClientHello.
    pub fn server(config: &ServerConfig, entropy: &Entropy, now: u64) -> Session {
        Session::around(Handshake::server(config, entropy, now))
    }

    fn around(handshake: Handshake) -> Session {
        Session {
            handshake,
            output: Vec::new(),
            plain: Vec::new(),
            closed: false,
        }
    }

    /// Takes bytes that came from the peer, in any pieces. On an error, the alert to send
    /// is already in the output: send it, and close the stream.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let _ = bytes;
        Err(Error::local(Alert::INTERNAL_ERROR, "not written yet"))
    }

    /// The bytes to send, which are taken away.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Encrypts data for the peer, into the output. Before the handshake is done, it waits
    /// and goes out once it is.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let _ = data;
        if self.closed {
            return Err(Error::Closed);
        }
        Err(Error::local(Alert::INTERNAL_ERROR, "not written yet"))
    }

    /// The data that came from the peer since the last call.
    pub fn read(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.plain)
    }

    /// Whether the handshake is done, so that data goes out at once.
    pub fn is_ready(&self) -> bool {
        self.handshake.is_done()
    }

    /// Whether the peer sent close_notify: nothing more will come.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Sends close_notify. Nothing can be written after it.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Sends a KeyUpdate and uses the next secret from now on. `ask_peer` asks the peer to
    /// update its own too.
    pub fn update_keys(&mut self, ask_peer: bool) -> Result<(), Error> {
        let _ = ask_peer;
        Err(Error::local(Alert::INTERNAL_ERROR, "not written yet"))
    }

    /// The handshake, for its ALPN, certificates and the like.
    pub fn handshake(&self) -> &Handshake {
        &self.handshake
    }

    /// The same, to accept or refuse the peer's certificates with `Verify::Caller`.
    pub fn handshake_mut(&mut self) -> &mut Handshake {
        &mut self.handshake
    }
}
