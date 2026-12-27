//! What guests type in: PINs of tickets and passwords of links, checked with Argon2id
//! (reference: `core/crypto/argon2id.ts` and the PIN part of `core/guestTickets.ts`).
use crate::crypto::{b64, random, unb64};
use crate::value::utf16_len;
use anyhow::{anyhow, ensure, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

/// What a guess costs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}
/// OWASP: 19 MiB, 2 passes, 1 lane.
impl Default for Cost {
    fn default() -> Self {
        Self { memory_kib: 19456, iterations: 2, parallelism: 1 }
    }
}
impl Cost {
    /// More than that would let whoever writes a ticket keep a server busy.
    pub(crate) fn is_acceptable(&self) -> bool {
        (1024..=65536).contains(&self.memory_kib)
            && (1..=10).contains(&self.iterations)
            && (1..=4).contains(&self.parallelism)
            && self.memory_kib >= 8 * self.parallelism
    }
}

pub fn argon2id(password: &[u8], salt: &[u8], cost: Cost, len: usize) -> Result<Vec<u8>> {
    let params = Params::new(cost.memory_kib, cost.iterations, cost.parallelism, Some(len)).map_err(|e| anyhow!("argon2id: {e}"))?;
    let mut out = vec![0; len];
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    hasher.hash_password_into(password, salt, &mut out).map_err(|e| anyhow!("argon2id: {e}"))?;
    Ok(out)
}

/// Upper and lower case, spaces and full-width digits make no difference.
pub fn normalize(pin: &str) -> String {
    // What a regular expression of JavaScript takes for a space.
    let space = |c: char| c.is_whitespace() && c != '\u{85}' || c == '\u{feff}';
    pin.nfkc().collect::<String>().to_lowercase().chars().filter(|c| !space(*c)).collect()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PinHash {
    pub algorithm: String,
    pub salt: String,
    pub hash: String,
    #[serde(rename = "memoryKiB")]
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}
impl PinHash {
    pub fn of(pin: &str, cost: Cost) -> Result<Self> {
        let pin = normalize(pin);
        ensure!(utf16_len(&pin) >= 4, "guest ticket: the PIN needs at least 4 characters");
        let salt = random::<16>();
        Ok(Self {
            algorithm: "argon2id".into(),
            hash: b64(&argon2id(pin.as_bytes(), &salt, cost, 32)?),
            salt: b64(&salt),
            memory_kib: cost.memory_kib,
            iterations: cost.iterations,
            parallelism: cost.parallelism,
        })
    }
    fn cost(&self) -> Cost {
        Cost { memory_kib: self.memory_kib, iterations: self.iterations, parallelism: self.parallelism }
    }
    pub(crate) fn is_acceptable(&self) -> bool {
        self.algorithm == "argon2id" && self.cost().is_acceptable()
    }
    /// Fails for a hash that would cost too much.
    pub fn matches(&self, pin: &str) -> Result<bool> {
        ensure!(self.is_acceptable(), "guest ticket: PIN parameters out of bounds");
        let expected = unb64(&self.hash)?;
        let len = if (16..=64).contains(&expected.len()) { expected.len() } else { 32 };
        let actual = argon2id(normalize(pin).as_bytes(), &unb64(&self.salt)?, self.cost(), len)?;
        // Takes as long for a hash that differs at once as for one that differs at the end.
        let differs = actual.iter().zip(&expected).fold(0, |d, (a, b)| d | (a ^ b));
        Ok(differs == 0 && actual.len() == expected.len())
    }
    /// Another one for another PIN.
    pub fn fingerprint(&self) -> String {
        format!("{}:{}", self.salt, self.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hex;

    // ts: GuestTickets › BLAKE2b-512 of 'abc' (RFC 7693, appendix A)
    #[test]
    fn blake2b() {
        use blake2::Digest;
        assert_eq!(
            hex(&blake2::Blake2b512::digest(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    // ts: GuestTickets › Argon2id test vector (RFC 9106 §5.3)
    #[test]
    fn rfc_vector() {
        let data = argon2::AssociatedData::new(&[4; 12]).unwrap();
        let params = argon2::ParamsBuilder::new().m_cost(32).t_cost(3).p_cost(4).output_len(32).data(data).build().unwrap();
        let mut out = [0; 32];
        let hasher = Argon2::new_with_secret(&[3; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        hasher.hash_password_into(&[1; 32], &[2; 16], &mut out).unwrap();
        assert_eq!(hex(&out), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    }

    // ts: GuestTickets › larger memory: several address blocks per segment, several passes and lanes
    #[test]
    fn larger_memory() {
        let cost = |memory_kib, iterations, parallelism| Cost { memory_kib, iterations, parallelism };
        assert_eq!(
            hex(&argon2id(b"password", b"somesalt", cost(1024, 2, 1), 32).unwrap()),
            "ec57ec9c0eaf51eeea2e92ffdcaa9cdee478f1927215b515b7b8d66657f41ed9"
        );
        assert_eq!(
            hex(&argon2id(b"pw", b"saltsalt", cost(4096, 3, 3), 40).unwrap()),
            "570b81ab15e23a7265ea8ebbd7b4fdeb37871149f8258725170629de069ac4526be94d029da5b415"
        );
    }
}
