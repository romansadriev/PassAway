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
    /// Deliberately not `serde_json::Error`: its message quotes the input
    /// ("invalid type: string \"hunter2\"…"), and the input here is a
    /// decrypted item. Only the error class and position are kept.
    #[error("failed to (de)serialize vault item: {category} error at line {line}, column {column}")]
    Serde { category: &'static str, line: usize, column: usize },
}

impl From<serde_json::Error> for CryptoError {
    fn from(e: serde_json::Error) -> Self {
        CryptoError::Serde {
            category: json_error_category(&e),
            line: e.line(),
            column: e.column(),
        }
    }
}

/// The class of a JSON error without any of the offending input.
pub fn json_error_category(e: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match e.classify() {
        Category::Io => "I/O",
        Category::Syntax => "syntax",
        Category::Data => "data",
        Category::Eof => "unexpected end of input",
    }
}

/// A JSON error message that is safe to show or log even when the input is
/// secret: class and position only.
pub fn redacted_json_error(e: &serde_json::Error) -> String {
    format!("{} error at line {}, column {}", json_error_category(e), e.line(), e.column())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_errors_never_quote_the_input() {
        let secret = "hunter2-Secret";
        let error = serde_json::from_str::<u64>(&format!("\"{secret}\"")).unwrap_err();
        assert!(error.to_string().contains(secret), "precondition: serde_json quotes its input");
        assert!(!redacted_json_error(&error).contains(secret));
        let converted = CryptoError::from(error);
        assert!(!converted.to_string().contains(secret));
        assert!(!format!("{converted:?}").contains(secret));
    }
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
