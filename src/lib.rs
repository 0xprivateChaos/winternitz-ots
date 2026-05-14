use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};

const W: u16 = 256;
const L1: usize = 32;
const L2: usize = 2;
/// The total number of fragments in a key (message parts + checksum parts)
const L: usize = L1 + L2;

type Fragment = [u8; 32];

/// Represents a WOTS private key, composed of L randomly generated fragments
#[derive(Debug, Default)]
struct WotsPrivateKey {
    keys: Vec<Fragment>,
}

/// Represents a WOTS public key, composed of L randomly generated fragments
#[derive(Debug, PartialEq, Eq)]
struct WotsPublicKey {
    keys: Vec<Fragment>,
}

/// Represents a WOTS signature
#[derive(Debug, PartialEq, Eq)]
struct WotsSignature {
    keys: Vec<Fragment>,
}

impl WotsPrivateKey {
    /// Generates a new random private key
    pub fn new() -> Self {
        let mut rng = rand::rng();
        // create an empty Vec<Fragment>
        let mut keys: Vec<Fragment> = Vec::with_capacity(L);
        // loop l times
        // Each iteration: generate a random 32-byte array and push it
        for _ in 0..L {
            let mut key_fragment = [0u8; 32];
            rng.fill_bytes(&mut key_fragment);
            keys.push(key_fragment);
        }

        Self { keys }
    }

    /// Generate the corresponding public key from this private key
    pub fn to_public(&self) -> WotsPublicKey {
        let mut keys: Vec<Fragment> = Vec::with_capacity(L);

        for priv_key_frag in &self.keys {
            keys.push(hash_chain(priv_key_frag, W));
        }

        WotsPublicKey { keys }
    }

    /// sign msg hash with a private key
    pub fn sign(&self, msg_hash: &Fragment) -> WotsSignature {
        let csum = checksum(msg_hash);

        let signature_keys = self
            .keys
            .iter()
            .zip(msg_hash.iter().chain(csum.iter()))
            .map(|(priv_key_frag, &msg_byte)| {
                let iterations = msg_byte as u16;
                hash_chain(priv_key_frag, iterations)
            })
            .collect();

        WotsSignature {
            keys: signature_keys,
        }
    }
}

impl WotsPublicKey {
    /// verify the signature
    pub fn verify(&self, msg_hash: &Fragment, sig: &WotsSignature) -> bool {
        if sig.keys.len() != L {
            return false;
        }

        let csum = checksum(msg_hash);

        let recovered_keys: Vec<Fragment> = sig
            .keys
            .iter()
            .zip(msg_hash.iter().chain(csum.iter()))
            .map(|(sig_fragment, &msg_byte)| {
                let iterations = W - (msg_byte as u16);
                hash_chain(sig_fragment, iterations)
            })
            .collect();

        // compare the recovered public keys fragments with actual public key fragments
        self.keys == recovered_keys
    }
}

fn hash_chain(start: &Fragment, n: u16) -> Fragment {
    let mut result = *start;

    for _ in 0..n {
        let hash = Sha256::digest(&result);
        result = hash.into(); // converts to [u8; 32]
    }

    result
}

/// Calculates checksum which is appended to the signature. Prevents man-in-the-middle attack
fn checksum(msg: &[u8]) -> [u8; L2] {
    let mut csum: u16 = 0;
    for &x in msg {
        csum += W - (x as u16)
    }
    [(csum >> 8) as u8, (csum & 0xFF) as u8]
}

#[cfg(test)]
mod test {
    use super::*;

    // helper function to hash the message
    fn hash_message(message: &str) -> Fragment {
        let hash = Sha256::digest(message);
        return hash.into();
    }

    #[test]
    fn test_hash_chain_zero_iteration() {
        // when n = 0
        let input: Fragment = [42u8; 32];
        let output = hash_chain(&input, 0);

        assert_eq!(input, output);
    }

    #[test]
    fn test_hash_chain_one_iteration() {
        // when n = 1
        let input: Fragment = [42u8; 32];
        let output = hash_chain(&input, 1);

        let expected: Fragment = Sha256::digest(&input).into();

        assert_eq!(output, expected);
    }

    #[test]
    fn test_hash_chain_comosition() {
        // hashing x for (a + b) times should equal
        // hashing x for a times, then hashing that result b times
        let input: Fragment = [42u8; 32];
        let a: u16 = 4;
        let b: u16 = 3;
        let result1 = hash_chain(&input, a);
        let result2 = hash_chain(&result1, b);
        let result3 = hash_chain(&input, a + b);

        assert_eq!(result2, result3);
    }

    #[test]
    fn test_keygen_lengths() {
        let sk = WotsPrivateKey::new();
        let pk = sk.to_public();

        assert_eq!(sk.keys.len(), L);
        assert_eq!(pk.keys.len(), L);
    }

    #[test]
    fn test_public_key_differs_from_private() {
        let sk = WotsPrivateKey::new();
        let pk = sk.to_public();

        assert!(sk.keys.iter().zip(pk.keys.iter()).all(|(s, p)| s != p));
    }

    #[test]
    fn test_checksum_all_zeros() {
        let msg = [0u8; 32];
        let result = checksum(&msg);

        assert_eq!(result, [0x20, 0x00]);
    }

    #[test]
    fn test_checksum_all_maxx() {
        let msg = [255u8; 32];
        let result = checksum(&msg);

        assert_eq!(result, [0x00, 0x20]);
    }

    #[test]
    fn test_checksum_known_value() {
        let mut msg = [0u8; 32];
        msg[5] = 10;

        let result = checksum(&msg);
        assert_eq!(result, [0x1F, 0xF6]);
    }

    #[test]
    fn test_sign_and_verify() {
        let sk = WotsPrivateKey::new();
        let pk = sk.to_public();
        let message_hash = hash_message("Message");
        let diff_message_hash = hash_message("Massage");
        let sig = sk.sign(&message_hash);
        
        assert!(pk.verify(&message_hash, &sig));
        assert!(!pk.verify(&diff_message_hash, &sig));
    }
}
