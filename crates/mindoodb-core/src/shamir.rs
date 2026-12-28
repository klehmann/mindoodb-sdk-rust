//! Shamir's secret sharing over GF(2^8): any `threshold` shares give the secret back,
//! fewer say nothing about it. A share is the secret's length plus one byte, the x
//! coordinate last, as in the TypeScript version and the package `shamir-secret-sharing`.
use crate::crypto::random;
use anyhow::{ensure, Result};

/// With the reduction polynomial of AES. Takes the same time for all values.
pub(crate) fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    for _ in 0..8 {
        out ^= a & (b & 1).wrapping_neg();
        a = (a << 1) ^ (0x1b & (a >> 7).wrapping_neg());
        b >>= 1;
    }
    out
}
/// `a` to the power of 254; 0 for 0.
fn inverse(a: u8) -> u8 {
    let mut out = 1;
    for _ in 0..7 {
        out = mul(out, a);
        out = mul(out, out);
    }
    out
}

/// A random number below `n`, each as likely as the others.
pub(crate) fn below(n: usize) -> usize {
    debug_assert!((1..=256).contains(&n));
    loop {
        let r = random::<1>()[0] as usize;
        if r < 256 - 256 % n {
            return r % n;
        }
    }
}

pub fn split(secret: &[u8], shares: usize, threshold: usize) -> Result<Vec<Vec<u8>>> {
    ensure!(!secret.is_empty(), "the secret must not be empty");
    ensure!((2..=shares).contains(&threshold) && shares <= 255, "need 2 <= threshold <= shares <= 255");
    let mut xs: Vec<u8> = (1..=255).collect();
    for i in 0..shares {
        xs.swap(i, i + below(255 - i));
    }
    let mut out: Vec<Vec<u8>> = vec![Vec::with_capacity(secret.len() + 1); shares];
    for byte in secret {
        let factors: Vec<u8> = (1..threshold).map(|_| random::<1>()[0]).collect();
        for (share, x) in out.iter_mut().zip(&xs) {
            share.push(factors.iter().fold(0, |y, f| mul(y ^ f, *x)) ^ byte);
        }
    }
    out.iter_mut().zip(xs).for_each(|(share, x)| share.push(x));
    Ok(out)
}

/// With too few shares the result is wrong, which only its use shows.
pub fn combine(shares: &[Vec<u8>]) -> Result<Vec<u8>> {
    ensure!(shares.len() >= 2, "need at least two shares");
    let len = shares[0].len();
    ensure!(len >= 2, "share too short");
    ensure!(shares.iter().all(|s| s.len() == len), "shares have different lengths");
    let xs: Vec<u8> = shares.iter().map(|s| s[len - 1]).collect();
    ensure!(!xs.contains(&0), "invalid share x-coordinate");
    ensure!((1..xs.len()).all(|i| !xs[..i].contains(&xs[i])), "duplicate share");
    // Lagrange polynomials at 0. Subtraction is xor.
    let weight = |i: usize| (0..xs.len()).filter(|j| *j != i).fold(1, |w, j| mul(w, mul(xs[j], inverse(xs[j] ^ xs[i]))));
    let weights: Vec<u8> = (0..xs.len()).map(weight).collect();
    Ok((0..len - 1).map(|b| shares.iter().zip(&weights).fold(0, |v, (s, w)| v ^ mul(s[b], *w))).collect())
}
