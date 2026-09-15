use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed")]
    Kdf,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed: wrong key, or ciphertext is corrupted/tampered with")]
    Decrypt,
    #[error("invalid byte length for this operation")]
    InvalidLength,
    #[error("invalid padding on decrypted plaintext")]
    InvalidPadding,
    #[error("invalid or mistyped recovery key")]
    InvalidRecoveryKey,
    #[error("failed to (de)serialize vault item: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("local store crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[cfg(feature = "sqlite")]
    #[error("local store database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("local store error: {0}")]
    Backend(String),
}
