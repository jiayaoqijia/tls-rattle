use crate::Scheme;

#[test]
fn codes() {
    for scheme in Scheme::ALL {
        assert_eq!(Scheme::from_code(scheme.code()), Some(scheme));
    }
    assert_eq!(Scheme::from_code(0x0203), None);
}
