// ============================================================
// abjsec-crypto: BLAKE3, Ed25519, AES-256-GCM, ChaCha20-Poly1305
// ============================================================
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use blake3;
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaKey, Nonce as ChaNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng as RandOsRng;
use sha2::{Sha256, Sha512, Digest};
use argon2::{self, Config};

#[derive(Debug)]
pub enum CryptoError {
    InvalidKey,
    InvalidNonce,
    EncryptionFailed,
    DecryptionFailed,
    SignatureError,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for CryptoError {}

pub struct CryptoEngine;

impl CryptoEngine {
    /// BLAKE3 hashing — fastest modern hash
    pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
        let hash = blake3::hash(data);
        *hash.as_bytes()
    }

    /// SHA3-512
    pub fn sha3_512(data: &[u8]) -> [u8; 64] {
        use sha3::Digest;
        let mut hasher = sha3::Sha3_512::new();
        hasher.update(data);
        let result = hasher.finalize();
        let mut out = [0u8; 64];
        out.copy_from_slice(&result);
        out
    }

    /// AES-256-GCM encrypt
    pub fn aes256_gcm_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let key = Key::<Aes256Gcm>::from_slice(key);
        let cipher = Aes256Gcm::new(key);
        let nonce_bytes: [u8; 12] = rand::random();
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok((ciphertext, nonce_bytes.to_vec()))
    }

    /// AES-256-GCM decrypt
    pub fn aes256_gcm_decrypt(key: &[u8; 32], ciphertext: &[u8], nonce: &[u8; 12]) -> Result<Vec<u8>, CryptoError> {
        let key = Key::<Aes256Gcm>::from_slice(key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce);

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(plaintext)
    }

    /// ChaCha20-Poly1305 encrypt
    pub fn chacha20_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        let key = ChaKey::from_slice(key);
        let cipher = ChaCha20Poly1305::new(key);
        let nonce_bytes: [u8; 12] = rand::random();
        let nonce = ChaNonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok((ciphertext, nonce_bytes.to_vec()))
    }

    /// Ed25519 key generation
    pub fn ed25519_generate() -> (Vec<u8>, Vec<u8>) {
        let mut csprng = RandOsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key = signing_key.verifying_key();

        (signing_key.to_bytes().to_vec(), verifying_key.to_bytes().to_vec())
    }

    /// Ed25519 sign
    pub fn ed25519_sign(private_key: &[u8; 32], message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let signing_key = SigningKey::from_bytes(private_key);
        let signature = signing_key.sign(message);
        Ok(signature.to_bytes().to_vec())
    }

    /// Ed25519 verify
    pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
        let verifying_key = VerifyingKey::from_bytes(public_key)
            .map_err(|_| CryptoError::InvalidKey)?;
        let sig = Signature::from_bytes(signature);
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CryptoError::SignatureError)
    }

    /// Argon2id key derivation
    pub fn argon2id_password_hash(password: &[u8], salt: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let config = Config {
            variant: argon2::Variant::Argon2id,
            ..Default::default()
        };
        argon2::hash_raw(password, salt, &config)
            .map_err(|_| CryptoError::EncryptionFailed)
    }

    /// Rolling XOR cipher
    pub fn rolling_xor(data: &[u8], key: &[u8]) -> Vec<u8> {
        data.iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect()
    }

    /// RC4 stream cipher
    pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut s: Vec<u8> = (0..=255).collect();
        let mut j: usize = 0;

        for i in 0..256 {
            j = (j + s[i] as usize + key[i % key.len()] as usize) % 256;
            s.swap(i, j);
        }

        let mut i: usize = 0;
        j = 0;
        let mut result = Vec::with_capacity(data.len());

        for &byte in data {
            i = (i + 1) % 256;
            j = (j + s[i] as usize) % 256;
            s.swap(i, j);
            let k = s[(s[i] as usize + s[j] as usize) % 256];
            result.push(byte ^ k);
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake3() {
        let hash = CryptoEngine::blake3_hash(b"test data");
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_aes_roundtrip() {
        let key = rand::random::<[u8; 32]>();
        let plaintext = b"Secret message for Abdullajanov Security Lab";
        let (ciphertext, nonce) = CryptoEngine::aes256_gcm_encrypt(&key, plaintext).unwrap();
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(&nonce);
        let decrypted = CryptoEngine::aes256_gcm_decrypt(&key, &ciphertext, &nonce_arr).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_ed25519_sign_verify() {
        let (priv_key, pub_key) = CryptoEngine::ed25519_generate();
        let mut priv_arr = [0u8; 32];
        priv_arr.copy_from_slice(&priv_key);
        let mut pub_arr = [0u8; 32];
        pub_arr.copy_from_slice(&pub_key);

        let msg = b"Abdullajanov Security Lab - Authorized Pentest";
        let sig = CryptoEngine::ed25519_sign(&priv_arr, msg).unwrap();
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig);

        assert!(CryptoEngine::ed25519_verify(&pub_arr, msg, &sig_arr).is_ok());
    }

    #[test]
    fn test_rc4() {
        let key = b"supersecretkey";
        let data = b"Hello from ABJSEC!";
        let encrypted = CryptoEngine::rc4(key, data);
        let decrypted = CryptoEngine::rc4(key, &encrypted);
        assert_eq!(&decrypted, data);
    }
}