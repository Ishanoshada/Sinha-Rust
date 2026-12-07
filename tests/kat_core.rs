//! Known-answer tests ported from the Python package's `tests/core_kat.json`
//! and `tests/test_core.py`. Values are copied verbatim from that file.

#[test]
fn perm_kat() {
    let cols: [u64; 8] = {
        let mut c = [0u64; 8];
        for i in 0..8u64 {
            c[i as usize] = 0x0123456789ABCDEFu64.wrapping_mul(i + 1);
        }
        c
    };
    let out = sinha::core::perm(cols);
    let expected: [u64; 8] = [
        16566116929708556193,
        8170350660622396174,
        9415580798642215084,
        3544236239663430723,
        11861261672708893923,
        14054931832686048737,
        10616604487285858316,
        13023174856750796360,
    ];
    assert_eq!(out, expected);
}

#[test]
fn xof_kat() {
    let data = vec![b'x'; 37];
    let out = sinha::core::xof(&data, 70, 12);
    let hex: String = out.iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(
        hex,
        "22ba67309e1ef67e14144a9f60887c2af12dfd4b370ae93d1e0c8191a6bd347d1b4ce9798d86e4ec1cab23b99824ca6939f71d72fb355f8ce87101ed2f62e48e2f876a182de3"
    );
}

#[test]
fn hash_and_mac_kat() {
    let hash_abc = sinha::hashing::sinha_hash("abc", 43, 0, true);
    assert_eq!(hash_abc, "\u{0d8c}\u{0da3}\u{0dbd}\u{0db8}\u{0d8e}\u{0da2}\u{0da8}\u{0da3}\u{0dbd}\u{0d92}\u{0d8f}\u{0de9}\u{0db6}\u{0d96}\u{0da1}\u{0d9d}\u{0d8a}\u{0db4}\u{0d96}\u{0dab}\u{0db7}\u{0dc2}\u{0dad}\u{0d90}\u{0d96}\u{0d87}\u{0da7}\u{0dc0}\u{0da0}\u{0dc3}\u{0d86}\u{0d8d}\u{0db3}\u{0d9e}\u{0d93}\u{0d89}\u{0dad}\u{0d87}\u{0dbd}\u{0de6}\u{0da7}\u{0da2}\u{0da3}");

    let long_input = "\u{0dc1}\u{0dca}\u{200d}\u{0dbb}\u{0dd3} \u{0dbd}\u{0d82}\u{0d9a}\u{0dcf}".repeat(40);
    let hash_long = sinha::hashing::sinha_hash(long_input.as_str(), 43, 0, true);
    assert_eq!(hash_long, "\u{0dc5}\u{0d88}\u{0d87}\u{0d8c}\u{0db6}\u{0dae}\u{0de9}\u{0d9a}\u{0d8a}\u{0d9a}\u{0dad}\u{0daf}\u{0d86}\u{0de7}\u{0d93}\u{0d8c}\u{0db8}\u{0db4}\u{0da2}\u{0d94}\u{0dba}\u{0d86}\u{0db3}\u{0db5}\u{0d8e}\u{0da9}\u{0d8e}\u{0d9d}\u{0d9b}\u{0da3}\u{0d88}\u{0d91}\u{0d89}\u{0dbd}\u{0d85}\u{0dc4}\u{0dc2}\u{0db3}\u{0dc0}\u{0d91}\u{0d9d}\u{0d89}\u{0dac}");

    let key = vec![b'k'; 32];
    let data = b"data".repeat(50);
    let mac = sinha::hashing::sinha_mac(key.as_slice(), data.as_slice(), 24);
    assert_eq!(mac, "\u{0d9b}\u{0daf}\u{0de6}\u{0d8c}\u{0d94}\u{0db9}\u{0dab}\u{0da5}\u{0d8e}\u{0da9}\u{0d9e}\u{0daa}\u{0dbd}\u{0db9}\u{0d96}\u{0dc4}\u{0d88}\u{0de7}\u{0da8}\u{0da8}\u{0d8c}\u{0db3}\u{0d88}\u{0dea}");
}
