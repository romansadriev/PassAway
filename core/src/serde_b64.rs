//! Byte fields serialize as base64 strings (compact JSON for exports and the
//! extension's storage) but still deserialize from the JSON number arrays
//! that Phase 0/1 wrote into `meta.json`, so existing vaults keep opening.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Deserializer, Serializer};

pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&STANDARD.encode(bytes))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Repr {
    Base64(String),
    Array(Vec<u8>),
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    match Repr::deserialize(deserializer)? {
        Repr::Base64(s) => STANDARD.decode(s).map_err(serde::de::Error::custom),
        Repr::Array(v) => Ok(v),
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Holder {
        #[serde(with = "super")]
        data: Vec<u8>,
    }

    #[test]
    fn writes_base64_reads_both() {
        let holder = Holder { data: vec![1, 2, 255] };
        let json = serde_json::to_string(&holder).unwrap();
        assert_eq!(json, r#"{"data":"AQL/"}"#);
        assert_eq!(serde_json::from_str::<Holder>(&json).unwrap(), holder);
        assert_eq!(serde_json::from_str::<Holder>(r#"{"data":[1,2,255]}"#).unwrap(), holder);
    }
}
