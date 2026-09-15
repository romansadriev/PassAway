//! Secret key wrappers.
//!
//! Every key type here refuses to implement `Clone`/`Debug`/serde on purpose:
//! key material should have exactly one owner and should never accidentally
//! end up in a log line or a serialized struct. Use `expose()` only at the
//! point where the raw bytes are actually needed (feeding a cipher/KDF).

use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroize;

pub const KEY_LEN: usize = 32;

macro_rules! secret_key_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub struct $name(SecretBox<[u8; KEY_LEN]>);

        impl $name {
            /// Takes ownership of raw key bytes. The caller's copy of `bytes`
            /// is zeroized before returning (best-effort: see `zeroize` crate
            /// caveats around compiler-introduced copies).
            pub fn new(mut bytes: [u8; KEY_LEN]) -> Self {
                let boxed = Box::new(bytes);
                bytes.zeroize();
                Self(SecretBox::new(boxed))
            }

            pub fn expose(&self) -> &[u8; KEY_LEN] {
                self.0.expose_secret()
            }
        }
    };
}

secret_key_type!(
    /// `Argon2id(master_password, salt)`. Never leaves the device, never
    /// transmitted to any server.
    MasterKey
);

secret_key_type!(
    /// The random 256-bit key that actually encrypts vault items. Wrapped
    /// under one or more `WrappedVaultKey`s (master password, recovery key,
    /// device keystore).
    VaultKey
);

impl VaultKey {
    /// A second owned copy, for code that must use the key outside the
    /// session lock (background sync). The temporary passed to `new` is
    /// zeroized there; both copies zeroize on drop.
    pub fn duplicate(&self) -> Self {
        Self::new(*self.expose())
    }

    /// Generates a fresh random `VaultKey` for a brand-new vault, from the
    /// OS CSPRNG.
    pub fn generate() -> Self {
        use rand::{rngs::OsRng, TryRngCore};
        let mut bytes = [0u8; KEY_LEN];
        OsRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failure");
        Self::new(bytes)
    }
}

secret_key_type!(
    /// Key material derived (via HKDF) from the recovery kit's BIP39-style
    /// entropy. Used only to unwrap a `VaultKey`.
    RecoveryKeyMaterial
);

secret_key_type!(
    /// Raw key handed to us by a platform-specific OS keystore (Android
    /// Keystore / Windows DPAPI). The keystore itself is the actual security
    /// boundary; this wrapper just lets device-bound unlock share the same
    /// wrap/unwrap code path as the other two methods.
    DeviceKeyMaterial
);

impl DeviceKeyMaterial {
    /// Generates fresh random key material to be sealed by a platform
    /// keystore (DPAPI, Android Keystore) and used to wrap a `VaultKey` for
    /// device-bound quick-unlock.
    pub fn generate() -> Self {
        use rand::{rngs::OsRng, TryRngCore};
        let mut bytes = [0u8; KEY_LEN];
        OsRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failure");
        Self::new(bytes)
    }
}
