use crate::{Alert, Error};

#[test]
fn alerts() {
    assert_eq!(
        Error::local(Alert::DECODE_ERROR, "test").alert(),
        Some(Alert(50))
    );
    assert_eq!(Error::Peer(Alert::UNKNOWN_CA).alert(), None);
}
