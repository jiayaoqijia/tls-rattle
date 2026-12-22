// The examples of FIPS 180-4 (from NIST's "Examples with intermediate values"), and
// updates in pieces of every size.

use crate::*;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn nist() {
    assert_eq!(
        hex(&SHA512(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        hex(&SHA384(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        hex(&SHA384(b"")),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    assert_eq!(
        hex(&SHA512(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );
}

#[test]
fn pieces() {
    let data: Vec<u8> = (0..400u32).map(|i| (i * 11 + 5) as u8).collect();
    let whole = SHA512(&data);
    for cut in 0..data.len() {
        let mut c = SHA512_Init();
        SHA512_Update(&mut c, &data[..cut]);
        SHA512_Update(&mut c, &data[cut..]);
        assert_eq!(SHA512_Final(&c), whole);
    }
}
