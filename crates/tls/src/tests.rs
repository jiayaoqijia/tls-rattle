use crate::{Alert, Error};

#[test]
fn alerts() {
    assert_eq!(
        Error::local(Alert::DECODE_ERROR, "test").alert(),
        Some(Alert(50))
    );
    assert_eq!(Error::Peer(Alert::UNKNOWN_CA).alert(), None);
}

/// A ClientHello's body with this block of extensions.
fn hello_with(block: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(block.len() as u16).to_be_bytes());
    body.extend_from_slice(block);
    body
}

/// As many extensions as a block holds, each once, and then one twice. They are read
/// in a moment, as each is looked for among the others in one step.
#[test]
fn extensions_once() {
    let mut block = Vec::new();
    for i in 0..16_000u16 {
        block.extend_from_slice(&(i * 4 + 3).to_be_bytes());
        block.extend_from_slice(&[0, 0]);
    }
    block.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0, 0, 0]);
    assert_eq!(crate::messages::extensions(&block).unwrap().len(), 16_002);
    let twice = Some(Alert::ILLEGAL_PARAMETER);
    for kind in [0u16, 3, 63_999, 0xffff] {
        let mut again = block.clone();
        again.extend_from_slice(&kind.to_be_bytes());
        again.extend_from_slice(&[0, 0]);
        let found = crate::messages::extensions(&again);
        assert_eq!(found.err().and_then(|error| error.alert()), twice, "{kind}");
    }

    // The groups of key_share, too.
    let share = |groups: &[u16]| {
        let mut list = Vec::new();
        for group in groups {
            list.extend_from_slice(&group.to_be_bytes());
            list.extend_from_slice(&[0, 32]);
            list.extend_from_slice(&[9; 32]);
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        let mut block = vec![0, 51];
        block.extend_from_slice(&(data.len() as u16).to_be_bytes());
        block.extend_from_slice(&data);
        crate::messages::read_client_hello(&hello_with(&block))
    };
    assert!(share(&[63, 64, 0x1d, 0xffff]).unwrap().share.is_some());
    let found = share(&[0x1d, 64, 0x1d]);
    assert_eq!(found.err().and_then(|error| error.alert()), twice);
}
