// The samples of RFC 9001, appendix A, and of RFC 9369, appendix A, for versions 1 and 2:
// the Initial keys, the client's and the server's Initial packets, and a short packet
// with ChaCha20-Poly1305.

use crate::handshake::Level;
use crate::quic::*;
use tls_crypto::{Suite, hkdf_expand_label, hkdf_extract};

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The client's Destination Connection ID in both appendices.
const CONNECTION_ID: &str = "8394c8f03e515708";

/// The CRYPTO frame of the client's Initial, before its PADDING.
const CLIENT_CRYPTO: &str = "\
    060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69\
    484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a\
    00080006001d0017001800100007000504616c706e000500050100000000003300260024001d0020\
    9370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
    0d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffff\
    ffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806\
    048000ffff";

/// The ACK and CRYPTO frames of the server's Initial.
const SERVER_PAYLOAD: &str = "\
    02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566d\
    c5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d10\
    81287c834d5311bcf32bb9da1a002b00020304";

/// The client's Initial, protected, of version 1 (RFC 9001, A.2).
const CLIENT_V1: &str = "\
    c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8ba\
    b936b47d92ec356c0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a12\
    82a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6\
    005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5\
    457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c2084dce25ff9b06cde5\
    35d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e\
    610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e3\
    0c5c4287e53805db059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c\
    7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63\
    ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d874\
    3eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7fe942b330407abf8\
    2a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00\
    f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc29\
    62e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f0\
    5796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c\
    1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198\
    e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009ddc324044e847a4f4a\
    0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd\
    d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de3\
    54270123cb11450efc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade\
    a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a\
    4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e5\
    66d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499dbd49adabc8676eef\
    023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e\
    8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbb\
    e2e30ecadd220723c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd8\
    04a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc852\
    44259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4\
    056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd46840647e78bfe706ca4cf5\
    e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";

/// The server's Initial, protected, of version 1 (RFC 9001, A.3).
const SERVER_V1: &str = "\
    cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a\
    1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9\
    c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d\
    20398c276456cbc42158407dd074ee";

/// The client's Initial, protected, of version 2 (RFC 9369, A.2).
const CLIENT_V2: &str = "\
    d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03\
    dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb\
    5a842d09747052f17ac2053d21f57c5d250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4\
    f03b55545243cf1a12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500\
    cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd6818f6625efce3b6de\
    f6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b\
    6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c\
    7777c023462239dd6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520\
    bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f\
    697545460c806910d2c355f1d253bc9d2452aaa549e27a1fac7cf4ed77f322e8fa894b6a83810a34\
    b361901751a6f5eb65a0326e07de7c1216ccce2d0193f958bb3850a833f7ae432b65bc5a53975c15\
    5aa4bcb4f7b2c4e54df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4\
    fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1\
    079d8b78aebd47876d330a30f6a8c6d61dd1ab5589329de714d19d61370f8149748c72f132f0fc99\
    f34d766c6938597040d8f9e2bb522ff99c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c44\
    6151adfeceb51b91abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd\
    80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db848265e3e5eb72df\
    e8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388\
    d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e5\
    7f32162a8560cacc7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61\
    f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e7071010d3f270121b493c\
    e85054ef58bada42310138fe081adb04e2bd901f2f13458b3d6758158197107c14ebb193230cd115\
    7380aa79cae1374a7c1e5bbcb80ee23e06ebfde206bfb0fcbc0edc4ebec309661bdd908d532eb0c6\
    adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1\
    34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1e86215c2d54e6670\
    e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd5d3b22dc2be80919b490437ae4f36a0a\
    e55edf1d0b5cb4e9a3ecabee93dfc6e38d209d0fa6536d27a5d6fbb17641cde27525d61093f1b280\
    72d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b53\
    6f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb199a37ddec60054547\
    3cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc";

/// The server's Initial, protected, of version 2 (RFC 9369, A.3).
const SERVER_V2: &str = "\
    dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698baeea26b91eb761d\
    9b89237bbf87263017915358230035f7fd3945d88965cf17f9af6e16886c61bfc703106fbaf3cb4c\
    fa52382dd16a393e42757507698075b2c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a\
    3e2c43edd9ce7ca84bed8521e2e140";

/// Protects a packet as RFC 9001, 5.3 and 5.4 say: seals the payload, takes the sample
/// 4 bytes after the start of the packet number, and masks the first byte and the
/// packet number, whose last `pn_len` bytes end the header.
fn protect(
    packet: &PacketKey,
    header: &HeaderKey,
    unprotected: &[u8],
    number: u64,
    pn_len: usize,
    payload: &[u8],
) -> Vec<u8> {
    let mut sealed = payload.to_vec();
    assert!(packet.seal(number, unprotected, &mut sealed));
    let sample: [u8; 16] = sealed[4 - pn_len..20 - pn_len].try_into().unwrap();
    let mask = header.mask(&sample);
    let mut out = unprotected.to_vec();
    out[0] ^= mask[0] & if out[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    let at = out.len() - pn_len;
    for i in 0..pn_len {
        out[at + i] ^= mask[1 + i];
    }
    out.extend_from_slice(&sealed);
    out
}

/// Takes the protection off again, with the header's length known, and checks that the
/// payload comes back, and that another packet number fails.
fn unprotect(
    packet: &PacketKey,
    header: &HeaderKey,
    protected: &[u8],
    header_len: usize,
    number: u64,
    pn_len: usize,
    payload: &[u8],
) {
    let at = header_len - pn_len;
    let sample: [u8; 16] = protected[at + 4..at + 20].try_into().unwrap();
    let mask = header.mask(&sample);
    let mut head = protected[..header_len].to_vec();
    head[0] ^= mask[0] & if head[0] & 0x80 != 0 { 0x0f } else { 0x1f };
    for i in 0..pn_len {
        head[at + i] ^= mask[1 + i];
    }
    let mut body = protected[header_len..].to_vec();
    let mut wrong = body.clone();
    assert!(packet.open(number, &head, &mut body));
    assert_eq!(body, payload);
    assert!(!packet.open(number + 1, &head, &mut wrong));
}

fn client_payload() -> Vec<u8> {
    let mut payload = bytes(CLIENT_CRYPTO);
    payload.resize(1162, 0);
    payload
}

struct Initial {
    version: Version,
    initial: &'static str,
    client: &'static str,
    client_key: &'static str,
    client_iv: &'static str,
    client_hp: &'static str,
    server: &'static str,
    server_key: &'static str,
    server_iv: &'static str,
    server_hp: &'static str,
    client_header: &'static str,
    client_packet: &'static str,
    server_header: &'static str,
    server_packet: &'static str,
}

const INITIALS: [Initial; 2] = [
    // RFC 9001, A.1 to A.3
    Initial {
        version: Version::V1,
        initial: "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44",
        client: "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
        client_key: "1f369613dd76d5467730efcbe3b1a22d",
        client_iv: "fa044b2f42a3fd3b46fb255c",
        client_hp: "9f50449e04a0e810283a1e9933adedd2",
        server: "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b",
        server_key: "cf3a5331653c364c88f0f379b6067e37",
        server_iv: "0ac1493ca1905853b0bba03e",
        server_hp: "c206b8d9b9f0f37644430b490eeaa314",
        client_header: "c300000001088394c8f03e5157080000449e00000002",
        client_packet: CLIENT_V1,
        server_header: "c1000000010008f067a5502a4262b50040750001",
        server_packet: SERVER_V1,
    },
    // RFC 9369, A.1 to A.3
    Initial {
        version: Version::V2,
        initial: "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba",
        client: "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b",
        client_key: "8b1a0bc121284290a29e0971b5cd045d",
        client_iv: "91f73e2351d8fa91660e909f",
        client_hp: "45b95e15235d6f45a6b19cbcb0294ba9",
        server: "0263db1782731bf4588e7e4d93b7463907cb8cd8200b5da55a8bd488eafc37c1",
        server_key: "82db637861d55e1d011f19ea71d5d2a7",
        server_iv: "dd13c276499c0249d3310652",
        server_hp: "edf6d05c83121201b436e16877593c3a",
        client_header: "d36b3343cf088394c8f03e5157080000449e00000002",
        client_packet: CLIENT_V2,
        server_header: "d16b3343cf0008f067a5502a4262b50040750001",
        server_packet: SERVER_V2,
    },
];

fn labels(version: Version) -> [&'static str; 3] {
    match version {
        Version::V1 => ["quic key", "quic iv", "quic hp"],
        Version::V2 => ["quicv2 key", "quicv2 iv", "quicv2 hp"],
    }
}

#[test]
fn initial_keys() {
    let suite = Suite::Aes128Gcm;
    for case in INITIALS {
        let salt: &[u8] = match case.version {
            Version::V1 => &SALT_V1,
            Version::V2 => &SALT_V2,
        };
        let initial = hkdf_extract(suite, salt, &bytes(CONNECTION_ID));
        assert_eq!(initial, bytes(case.initial));
        let secrets = initial_secrets(case.version, &bytes(CONNECTION_ID));
        assert!(secrets.level == Level::Initial);
        assert_eq!(secrets.suite, suite);
        assert_eq!(secrets.client, bytes(case.client));
        assert_eq!(secrets.server, bytes(case.server));
        let [key, iv, hp] = labels(case.version);
        for (secret, values) in [
            (
                &secrets.client,
                [case.client_key, case.client_iv, case.client_hp],
            ),
            (
                &secrets.server,
                [case.server_key, case.server_iv, case.server_hp],
            ),
        ] {
            let expand = |label: &str, len| {
                hkdf_expand_label(suite, secret, label.as_bytes(), &[], len).unwrap()
            };
            assert_eq!(expand(key, 16), bytes(values[0]));
            assert_eq!(expand(iv, 12), bytes(values[1]));
            assert_eq!(expand(hp, 16), bytes(values[2]));
            let packet = PacketKey::new(case.version, suite, secret).unwrap();
            assert_eq!(packet.iv.to_vec(), bytes(values[1]));
        }
    }
}

#[test]
fn initial_packets() {
    for case in INITIALS {
        let secrets = initial_secrets(case.version, &bytes(CONNECTION_ID));
        let suite = secrets.suite;
        let client = PacketKey::new(case.version, suite, &secrets.client).unwrap();
        let client_hp = HeaderKey::new(case.version, suite, &secrets.client).unwrap();
        let header = bytes(case.client_header);
        let payload = client_payload();
        let packet = protect(&client, &client_hp, &header, 2, 4, &payload);
        assert_eq!(packet, bytes(case.client_packet));
        unprotect(&client, &client_hp, &packet, header.len(), 2, 4, &payload);

        let server = PacketKey::new(case.version, suite, &secrets.server).unwrap();
        let server_hp = HeaderKey::new(case.version, suite, &secrets.server).unwrap();
        let header = bytes(case.server_header);
        let payload = bytes(SERVER_PAYLOAD);
        let packet = protect(&server, &server_hp, &header, 1, 2, &payload);
        assert_eq!(packet, bytes(case.server_packet));
        unprotect(&server, &server_hp, &packet, header.len(), 1, 2, &payload);
    }
}

/// The samples and masks that the appendices give for the client's Initial.
#[test]
fn initial_masks() {
    let cases = [
        (
            Version::V1,
            "d1b1c98dd7689fb8ec11d242b123dc9b",
            "437b9aec36",
        ),
        (
            Version::V2,
            "ffe67b6abcdb4298b485dd04de806071",
            "94a0c95e80",
        ),
    ];
    for (version, sample, mask) in cases {
        let secrets = initial_secrets(version, &bytes(CONNECTION_ID));
        let hp = HeaderKey::new(version, secrets.suite, &secrets.client).unwrap();
        let sample: [u8; 16] = bytes(sample).try_into().unwrap();
        assert_eq!(hp.mask(&sample).to_vec(), bytes(mask));
    }
}

/// RFC 9001, A.5, and RFC 9369, A.5: a short header with ChaCha20-Poly1305.
#[test]
fn chacha20_short_header() {
    let secret = bytes("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let cases = [
        (
            Version::V1,
            "e0459b3474bdd0e44a41c144",
            "e0459b3474bdd0e46d417eb0",
            "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9",
            "4cfe4189655e5cd55c41f69080575d7999c25a5bfb",
        ),
        (
            Version::V2,
            "a6b5bc6ab7dafce30ffff5dd",
            "a6b5bc6ab7dafce328ff4a29",
            "c69374c49e3d2a9466fa689e49d476db5d0dfbc87d32ceeaa6343fd0ae4c7d88",
            "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba",
        ),
    ];
    let suite = Suite::ChaCha20Poly1305;
    for (version, iv, nonce, ku, packet) in cases {
        let key = PacketKey::new(version, suite, &secret).unwrap();
        let hp = HeaderKey::new(version, suite, &secret).unwrap();
        assert_eq!(key.iv.to_vec(), bytes(iv));
        assert_eq!(key.nonce(654360564).to_vec(), bytes(nonce));
        assert_eq!(next_secret(version, suite, &secret), bytes(ku));
        let protected = protect(&key, &hp, &bytes("4200bff4"), 654360564, 3, &[1]);
        assert_eq!(protected, bytes(packet));
        unprotect(&key, &hp, &protected, 4, 654360564, 3, &[1]);
    }
}

#[test]
fn key_updates() {
    for suite in Suite::ALL {
        let secret = vec![7; suite.hash_len()];
        let next = next_secret(Version::V1, suite, &secret);
        assert_eq!(next.len(), suite.hash_len());
        assert_ne!(next, secret);
        assert_ne!(next, next_secret(Version::V2, suite, &secret));
        assert!(PacketKey::new(Version::V1, suite, &next).is_some());
        assert!(HeaderKey::new(Version::V2, suite, &next).is_some());
    }
}
