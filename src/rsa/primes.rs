//! Miller-Rabin primality testing and prime generation (OS-RNG based).
//! Direct port of `sinha/rsa/primes.py`.

use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand::RngCore;
use std::sync::OnceLock;

use super::constants::E;

fn small_primes() -> &'static [u64] {
    static SMALL: OnceLock<Vec<u64>> = OnceLock::new();
    SMALL
        .get_or_init(|| {
            let mut out = Vec::new();
            let mut p = 3u64;
            while p < 2000 {
                let mut prime = true;
                let mut q = 3u64;
                while q * q <= p {
                    if p % q == 0 {
                        prime = false;
                        break;
                    }
                    q += 2;
                }
                if prime {
                    out.push(p);
                }
                p += 2;
            }
            out
        })
        .as_slice()
}

/// Greatest common divisor.
pub fn gcd(a: &BigUint, b: &BigUint) -> BigUint {
    let (mut a, mut b) = (a.clone(), b.clone());
    while !b.is_zero() {
        let r = &a % &b;
        a = b;
        b = r;
    }
    a
}

/// Uniform random integer in [0, 2**bits).
pub fn rand_bits(bits: u64) -> BigUint {
    let nbytes = ((bits + 7) / 8) as usize;
    let mut buf = vec![0u8; nbytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let value = BigUint::from_bytes_be(&buf);
    let mask = (BigUint::one() << bits) - BigUint::one();
    value & mask
}

/// Uniform random integer in [0, n) via `os.urandom(len(n.bits)) % n`,
/// matching the Python witness-selection code's exact (slightly biased)
/// sampling method.
fn rand_below_biased(n: &BigUint) -> BigUint {
    let nbytes = ((n.bits() + 7) / 8).max(1) as usize;
    let mut buf = vec![0u8; nbytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    BigUint::from_bytes_be(&buf) % n
}

/// Trial division by small primes followed by Miller-Rabin.
pub fn is_prime(n: &BigUint, rounds: u32) -> bool {
    let two = BigUint::from(2u32);
    if *n < two {
        return false;
    }
    if (n % &two).is_zero() {
        return *n == two;
    }
    for &sp in small_primes() {
        let spb = BigUint::from(sp);
        if *n == spb {
            return true;
        }
        if (n % &spb).is_zero() {
            return false;
        }
    }
    let n_minus_1 = n - BigUint::one();
    let mut d = n_minus_1.clone();
    let mut s: u32 = 0;
    while (&d % &two).is_zero() {
        d /= &two;
        s += 1;
    }
    let n_minus_3 = n - BigUint::from(3u32);
    for _ in 0..rounds {
        let a = BigUint::from(2u32) + rand_below_biased(&n_minus_3);
        let mut x = a.modpow(&d, n);
        if x == BigUint::one() || x == n_minus_1 {
            continue;
        }
        let mut broke = false;
        for _ in 0..s.saturating_sub(1) {
            x = (&x * &x) % n;
            if x == n_minus_1 {
                broke = true;
                break;
            }
        }
        if !broke {
            return false;
        }
    }
    true
}

/// Prime with the top two bits set (so p*q has exactly 2*bits bits) and gcd(p-1, E) == 1.
pub fn gen_prime(bits: u64) -> BigUint {
    let e = BigUint::from(E);
    let top_bits = BigUint::from(0b11u32) << (bits - 2);
    loop {
        let candidate = rand_bits(bits) | &top_bits | BigUint::one();
        let candidate_minus_1 = &candidate - BigUint::one();
        if gcd(&candidate_minus_1, &e) == BigUint::one() && is_prime(&candidate, 40) {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_prime_checks() {
        assert!(!is_prime(&BigUint::from(1u32), 10));
        assert!(is_prime(&BigUint::from(2u32), 10));
        assert!(is_prime(&BigUint::from(3u32), 10));
        assert!(!is_prime(&BigUint::from(4u32), 10));
        assert!(is_prime(&BigUint::from(2003u32), 10));
        assert!(!is_prime(&BigUint::from(2001u32), 10));
    }

    #[test]
    fn gen_prime_is_prime_and_right_size() {
        let p = gen_prime(128);
        assert!(is_prime(&p, 40));
        assert_eq!(p.bits(), 128);
    }
}
