//! Modular inverse via the extended Euclidean algorithm, matching Python's
//! built-in three-argument `pow(base, -1, mod)`.

use num_bigint::{BigInt, BigUint};
use num_traits::{One, Signed, Zero};

fn extended_gcd(a: &BigInt, b: &BigInt) -> (BigInt, BigInt, BigInt) {
    let (mut old_r, mut r) = (a.clone(), b.clone());
    let (mut old_s, mut s) = (BigInt::one(), BigInt::zero());
    let (mut old_t, mut t) = (BigInt::zero(), BigInt::one());
    while !r.is_zero() {
        let quotient = &old_r / &r;
        let new_r = &old_r - &quotient * &r;
        old_r = r;
        r = new_r;
        let new_s = &old_s - &quotient * &s;
        old_s = s;
        s = new_s;
        let new_t = &old_t - &quotient * &t;
        old_t = t;
        t = new_t;
    }
    (old_r, old_s, old_t)
}

/// Compute `a^-1 mod m` for `gcd(a, m) == 1`. Panics if no inverse exists.
pub fn mod_inverse(a: &BigUint, m: &BigUint) -> BigUint {
    let a_signed = BigInt::from(a.clone());
    let m_signed = BigInt::from(m.clone());
    let (g, x, _) = extended_gcd(&a_signed, &m_signed);
    assert!(g.abs() == BigInt::one(), "modular inverse does not exist");
    let result = ((x % &m_signed) + &m_signed) % &m_signed;
    result.to_biguint().expect("result of mod is non-negative")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_inverse() {
        let a = BigUint::from(3u32);
        let m = BigUint::from(11u32);
        let inv = mod_inverse(&a, &m);
        assert_eq!((&inv * &a) % &m, BigUint::one());
    }
}
