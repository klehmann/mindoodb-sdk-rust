//! AES-256-CBC for writing in browsers. There the crate `aes` computes each block bit by bit, which takes five times as
//! long; for reading it does several at once, and is as quick as this. What SQLCipher brings for browsers works with
//! tables, too.
pub(super) struct Aes([[u32; 4]; 15]);

/// By byte: S-box, and one column of a round.
struct Tables([u8; 256], [[u32; 256]; 4]);
static T: Tables = tables();

const fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    r
}
const fn tables() -> Tables {
    let (mut s, mut round) = ([0x63u8; 256], [[0u32; 256]; 4]);
    // p runs through all numbers but 0, and q is 1 / p.
    let (mut p, mut q, mut n) = (1u8, 1u8, 0);
    while n < 255 {
        p = mul(p, 3);
        q = mul(q, 0xf6);
        s[p as usize] = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        n += 1;
    }
    let mut i = 0;
    while i < 1024 {
        let v = s[i % 256];
        round[i / 256][i % 256] = u32::from_be_bytes([mul(v, 2), v, v, mul(v, 3)]).rotate_right(8 * (i / 256) as u32);
        i += 1;
    }
    Tables(s, round)
}
fn words(b: &[u8]) -> [u32; 4] {
    std::array::from_fn(|i| u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
}
#[inline(always)]
fn xor(a: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}
#[inline(always)]
fn substitute(a: u32, b: u32, c: u32, d: u32) -> u32 {
    let s = |x: u32| T.0[(x & 255) as usize];
    u32::from_be_bytes([s(a >> 24), s(b >> 16), s(c >> 8), s(d)])
}
#[inline(always)]
fn mix(a: u32, b: u32, c: u32, d: u32) -> u32 {
    let t = |n: usize, x: u32| T.1[n][(x & 255) as usize];
    t(0, a >> 24) ^ t(1, b >> 16) ^ t(2, c >> 8) ^ t(3, d)
}
impl Aes {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        w[..4].copy_from_slice(&words(&key[..16]));
        w[4..8].copy_from_slice(&words(&key[16..]));
        for i in 8..60 {
            let x = w[i - 1];
            let x = match i % 8 {
                0 => substitute(x << 8, x << 8, x << 8, x >> 24) ^ 1 << (23 + i / 8),
                4 => substitute(x, x, x, x),
                _ => x,
            };
            w[i] = w[i - 8] ^ x;
        }
        Self(std::array::from_fn(|r| std::array::from_fn(|i| w[4 * r + i])))
    }
    /// Whole blocks in place.
    pub fn encrypt(&self, iv: &[u8; 16], page: &mut [u8]) {
        let mut x = words(iv);
        for block in page.as_chunks_mut::<16>().0 {
            x = xor(xor(x, words(block)), self.0[0]);
            for key in &self.0[1..14] {
                let [a, b, c, d] = x;
                x = xor([mix(a, b, c, d), mix(b, c, d, a), mix(c, d, a, b), mix(d, a, b, c)], *key);
            }
            let [a, b, c, d] = x;
            x = xor([substitute(a, b, c, d), substitute(b, c, d, a), substitute(c, d, a, b), substitute(d, a, b, c)], self.0[14]);
            for (to, word) in block.as_chunks_mut::<4>().0.iter_mut().zip(x) {
                to.copy_from_slice(&word.to_be_bytes());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};

    #[test]
    fn the_same_as_the_crate() {
        // FIPS 197, C.3: one block, which the mode leaves alone if the vector is empty.
        let mut block: [u8; 16] = std::array::from_fn(|i| i as u8 * 0x11);
        Aes::new(&std::array::from_fn(|i| i as u8)).encrypt(&[0; 16], &mut block);
        assert_eq!(crate::crypto::hex(&block), "8ea2b7ca516745bfeafc49904b496089");
        for blocks in [0, 1, 2, 5, 256] {
            for _ in 0..50 {
                let (key, iv) = (crate::crypto::random::<32>(), crate::crypto::random::<16>());
                let mut page: Vec<u8> = (0..blocks).flat_map(|_| crate::crypto::random::<16>()).collect();
                let mut same = page.clone();
                Aes::new(&key).encrypt(&iv, &mut page);
                let c = cbc::Encryptor::<aes::Aes256>::new(&key.into(), &iv.into());
                c.encrypt_padded::<NoPadding>(&mut same, blocks * 16).unwrap();
                assert!(page == same);
            }
        }
    }
}
