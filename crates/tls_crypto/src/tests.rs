use crate::Suite;

#[test]
fn codes() {
    for suite in Suite::ALL {
        assert_eq!(Suite::from_code(suite.code()), Some(suite));
    }
    assert_eq!(Suite::from_code(0x1304), None);
}
