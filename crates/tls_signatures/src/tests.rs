use crate::Scheme;

mod curves;
mod ecdsa;
mod ed25519;
mod rsa;

#[test]
fn codes() {
    for scheme in Scheme::ALL {
        assert_eq!(Scheme::from_code(scheme.code()), Some(scheme));
    }
    assert_eq!(Scheme::from_code(0x0203), None);
}

/// Bytes from hex, where "-" is empty.
pub fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len() % 2 == 0, "odd hex: {text}");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub fn hex32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

/// What a file of converted Wycheproof vectors gave.
#[derive(Default, Debug)]
pub struct Counts {
    pub valid: usize,
    pub invalid: usize,
    pub acceptable: usize,
    pub acceptable_accepted: usize,
    /// tcIds of a valid signature that was refused or an invalid one that was accepted
    pub wrong: Vec<u32>,
}

/// Runs the vectors of a file in the form of `vectors/*.txt`: "k" lines give the key
/// for `check`, "t" lines a test.
pub fn run(text: &str, check: impl Fn(&[Vec<u8>], &[u8], &[u8]) -> bool) -> Counts {
    let mut counts = Counts::default();
    let mut key: Vec<Vec<u8>> = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.first() {
            Some(&"k") => key = words[1..].iter().map(|w| hex(w)).collect(),
            Some(&"t") => {
                let id: u32 = words[1].parse().unwrap();
                let accepted = check(&key, &hex(words[3]), &hex(words[4]));
                match words[2] {
                    "v" => {
                        counts.valid += 1;
                        if !accepted {
                            counts.wrong.push(id);
                        }
                    }
                    "i" => {
                        counts.invalid += 1;
                        if accepted {
                            counts.wrong.push(id);
                        }
                    }
                    "a" => {
                        counts.acceptable += 1;
                        if accepted {
                            counts.acceptable_accepted += 1;
                        }
                    }
                    other => panic!("result {other}"),
                }
            }
            _ => {}
        }
    }
    counts
}

/// Runs a file, prints its counts, and fails on any wrong answer.
pub fn run_file(name: &str, text: &str, check: impl Fn(&[Vec<u8>], &[u8], &[u8]) -> bool) {
    let counts = run(text, check);
    eprintln!(
        "{name}: {} valid, {} invalid, {} acceptable ({} accepted), wrong: {:?}",
        counts.valid, counts.invalid, counts.acceptable, counts.acceptable_accepted, counts.wrong
    );
    assert!(counts.valid + counts.invalid > 0);
    assert!(
        counts.wrong.is_empty(),
        "{name}: wrong for tcIds {:?}",
        counts.wrong
    );
}
