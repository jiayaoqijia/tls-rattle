use crate::{Error, Roots};

#[test]
fn empty_roots() {
    assert!(Roots::new().is_empty());
    assert_eq!(Error::Expired.alert(), 45);
}
