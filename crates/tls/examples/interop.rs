// A client and a server over TCP, for tests against other TLS stacks. Not part of the
// library: it reads the clock and /dev/urandom, which the library never does.
//
//   interop client HOST PORT ROOTS.pem [NAME] [--cert CERT.pem --key KEY.pem] [--suite N]
//   interop server PORT CERT.pem KEY.pem [--client-ca CA.pem] [--count N]
//
// The client sends a GET and prints what comes back; the server answers each connection
// with "hello" in HTTP. Errors go to standard error, and the exit code is 1.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tls::{
    ClientConfig, Entropy, Identity, Roots, ServerConfig, ServerName, Session, Suite, Verify,
};

fn random() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut file = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    file.read_exact(&mut bytes).expect("/dev/urandom");
    bytes
}

fn entropy() -> Entropy {
    Entropy {
        random: random(),
        share: random(),
        signing: random(),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_file(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| fail(&format!("{path}: {error}")))
}

fn fail(message: &str) -> ! {
    eprintln!("interop: {message}");
    std::process::exit(1)
}

fn identity(cert: &str, key: &str) -> Identity {
    let chain = tls_x509::pem_certificates(&read_file(cert))
        .unwrap_or_else(|error| fail(&format!("{cert}: {error:?}")));
    let key = tls_x509::pem_private_key(&read_file(key))
        .unwrap_or_else(|error| fail(&format!("{key}: {error:?}")));
    Identity { chain, key }
}

fn roots(path: &str) -> Roots {
    let (roots, skipped) = Roots::from_pem(&read_file(path))
        .unwrap_or_else(|error| fail(&format!("{path}: {error:?}")));
    if skipped > 0 {
        eprintln!("interop: {skipped} roots of {path} have keys that aren't supported");
    }
    roots
}

/// Sends what the session has, and reads once. False at the end of the stream.
fn turn(session: &mut Session, stream: &mut TcpStream) -> Result<bool, String> {
    let out = session.take_output();
    if !out.is_empty() {
        stream.write_all(&out).map_err(|e| e.to_string())?;
    }
    let mut buffer = [0u8; 16384];
    match stream.read(&mut buffer) {
        Ok(0) => Ok(false),
        Ok(n) => {
            let result = session.receive(&buffer[..n]);
            let out = session.take_output();
            if !out.is_empty() {
                let _ = stream.write_all(&out);
            }
            result.map_err(|e| format!("{e:?}"))?;
            Ok(true)
        }
        Err(e) => Err(e.to_string()),
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).map(|s| s.as_str())
}

fn client(args: &[String]) {
    let (host, port, roots_path) = match args {
        [host, port, roots, ..] => (host, port, roots),
        _ => fail("client HOST PORT ROOTS.pem [NAME]"),
    };
    let name = match args.get(3) {
        Some(name) if !name.starts_with("--") => name.clone(),
        _ => host.clone(),
    };
    let mut config = ClientConfig::web(roots(roots_path));
    if let (Some(cert), Some(key)) = (flag(args, "--cert"), flag(args, "--key")) {
        config.identity = Some(identity(cert, key));
    }
    if let Some(code) = flag(args, "--suite") {
        let code = u16::from_str_radix(code.trim_start_matches("0x"), 16).unwrap_or(0);
        config.suites = vec![Suite::from_code(code).unwrap_or_else(|| fail("unknown suite"))];
    }
    let server_name = ServerName::parse(&name).unwrap_or_else(|| fail("a bad name"));
    let mut stream = TcpStream::connect(format!("{host}:{port}"))
        .unwrap_or_else(|error| fail(&error.to_string()));
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut session = Session::client(&config, &server_name, &entropy(), now());
    let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
    session.write(request.as_bytes()).ok();
    let mut answer = Vec::new();
    loop {
        match turn(&mut session, &mut stream) {
            Ok(more) => {
                answer.extend_from_slice(&session.read());
                if !more || session.is_closed() {
                    break;
                }
            }
            Err(error) => fail(&error),
        }
    }
    if !session.is_ready() {
        fail("the handshake didn't end");
    }
    session.close();
    let _ = stream.write_all(&session.take_output());
    let handshake = session.handshake();
    eprintln!(
        "interop: suite {:?}, ALPN {:?}, closed by peer: {}",
        handshake.suite(),
        handshake.alpn().map(String::from_utf8_lossy),
        session.is_closed()
    );
    std::io::stdout().write_all(&answer).ok();
}

fn server(args: &[String]) {
    let (port, cert, key) = match args {
        [port, cert, key, ..] => (port, cert, key),
        _ => fail("server PORT CERT.pem KEY.pem"),
    };
    let mut config = ServerConfig {
        suites: Suite::ALL.to_vec(),
        alpn: vec![b"http/1.1".to_vec()],
        identity: identity(cert, key),
        client_auth: None,
        quic: None,
    };
    if let Some(ca) = flag(args, "--client-ca") {
        config.client_auth = Some(Verify::Web(roots(ca)));
    }
    let count: usize = flag(args, "--count")
        .and_then(|n| n.parse().ok())
        .unwrap_or(1);
    let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
        .unwrap_or_else(|error| fail(&error.to_string()));
    let mut failures = 0;
    for _ in 0..count {
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(error) => fail(&error.to_string()),
        };
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut session = Session::server(&config, &entropy(), now());
        let mut request = Vec::new();
        let result = loop {
            match turn(&mut session, &mut stream) {
                Ok(more) => {
                    request.extend_from_slice(&session.read());
                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                        break Ok(());
                    }
                    if !more || session.is_closed() {
                        break Err("the stream ended".to_string());
                    }
                }
                Err(error) => break Err(error),
            }
        };
        match result {
            Ok(()) => {
                let body = b"hello\n";
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let mut all = answer.into_bytes();
                all.extend_from_slice(body);
                session.write(&all).ok();
                session.close();
                let _ = stream.write_all(&session.take_output());
                let peer = session.handshake().peer_certificates().len();
                eprintln!(
                    "interop: served, suite {:?}, client certificates {peer}",
                    session.handshake().suite()
                );
            }
            Err(error) => {
                failures += 1;
                eprintln!("interop: refused: {error}");
            }
        }
    }
    if failures > 0 {
        std::process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("client") => client(&args[1..]),
        Some("server") => server(&args[1..]),
        _ => fail("client ... or server ..."),
    }
}
