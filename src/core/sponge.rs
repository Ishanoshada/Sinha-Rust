//! Sinha sponge extendable-output function (rate 128 / capacity 384).
//! Direct port of `sinha/core/sponge.py`.

use super::constants::RATE;
use super::permutation::{p, xor_into};

/// Squeeze `outlen` bytes using the Sinha sponge and domain value.
pub fn xof(data: &[u8], outlen: usize, domain: u8) -> Vec<u8> {
    let mut state = [0u8; 64];
    state[48..56].copy_from_slice(b"SINHA-v2");
    state[56] = domain;
    state[57] = RATE as u8;
    p(&mut state);

    let mut padded = Vec::with_capacity(data.len() + RATE);
    padded.extend_from_slice(data);
    padded.push(0x80);
    let pad = (RATE - (padded.len() % RATE)) % RATE;
    padded.extend(std::iter::repeat(0u8).take(pad));

    for chunk in padded.chunks(RATE) {
        xor_into(&mut state, 0, chunk);
        p(&mut state);
    }

    let mut out = Vec::with_capacity(outlen);
    while out.len() < outlen {
        out.extend_from_slice(&state[..RATE]);
        p(&mut state);
    }
    out.truncate(outlen);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xof_basic_properties() {
        assert_eq!(xof(b"", 0, 8), Vec::<u8>::new());
        assert_eq!(xof(b"abc", 40, 8).len(), 40);
        assert_eq!(xof(b"t", 32, 8), xof(b"t", 32, 8));
        assert_ne!(xof(b"x", 32, 8), xof(b"x", 32, 9));
        assert_ne!(xof(b"a", 32, 8), xof(b"a\x00", 32, 8));
    }
}
