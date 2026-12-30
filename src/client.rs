//! What an app does, as small as possible: for the tests and for the load test.

use crate::crypto::{sha256, sha256_hex};
use crate::util::hex;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};

pub struct Identity {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    pub key: String,
    pub handle: String,
}

impl Identity {
    pub fn new() -> Result<Identity, String> {
        let rng = SystemRandom::new();
        let bad = |e: &dyn std::fmt::Display| e.to_string();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| bad(&e))?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng)
            .map_err(|e| bad(&e))?;
        let mut der =
            crate::util::unhex::<26>("3059301306072a8648ce3d020106082a8648ce3d030107034200")
                .ok_or("header")?
                .to_vec();
        der.extend_from_slice(pair.public_key().as_ref());
        Ok(Identity {
            pair,
            rng,
            key: B64.encode(&der),
            handle: hex(&sha256(&der)[..16]),
        })
    }

    pub fn sign(&self, parts: &[&str]) -> String {
        self.pair
            .sign(&self.rng, parts.join("\n").as_bytes())
            .map(|s| B64.encode(s.as_ref()))
            .unwrap_or_default()
    }

    pub fn presence(
        &self,
        ts: u64,
        username: &str,
        allow: &[&str],
        sealed: &str,
        calling: &str,
    ) -> Value {
        let (ts_text, allow) = (ts.to_string(), allow.join(","));
        let hashes = (sha256_hex(allow.as_bytes()), sha256_hex(sealed.as_bytes()));
        let sig = self.sign(&[
            "SCPT-LINK-PRESENCE-2",
            &self.handle,
            &ts_text,
            username,
            "Name",
            "ScreepT",
            &hashes.0,
            &hashes.1,
        ]);
        json!({ "key": self.key, "handle": self.handle, "username": username, "name": "Name", "app": "ScreepT", "allow": allow,
            "sealed": sealed, "calling": calling, "contacts": true, "ts": ts, "sig": sig })
    }

    pub fn lookup(&self, ts: u64, who: &str) -> Value {
        let sig = self.sign(&["SCPT-LINK-LOOKUP-1", &self.handle, &ts.to_string(), who]);
        json!({ "req": self.handle, "who": who, "ts": ts, "sig": sig })
    }

    pub fn invite(&self, ts: u64, who: &str, blob: &str) -> Value {
        let sig = self.sign(&[
            "SCPT-LINK-INVITE-1",
            &self.handle,
            &ts.to_string(),
            who,
            "600",
            &sha256_hex(blob.as_bytes()),
        ]);
        json!({ "req": self.handle, "who": who, "ttl": 600, "blob": blob, "ts": ts, "sig": sig })
    }

    pub fn invite_done(&self, ts: u64, from: &str) -> Value {
        let sig = self.sign(&[
            "SCPT-LINK-INVITE-DONE-1",
            &self.handle,
            &ts.to_string(),
            from,
        ]);
        json!({ "req": self.handle, "who": from, "ts": ts, "sig": sig })
    }

    pub fn forget(&self, ts: u64) -> Value {
        json!({ "key": self.key, "ts": ts, "sig": self.sign(&["SCPT-LINK-FORGET-1", &self.handle, &ts.to_string()]) })
    }

    pub fn letter(&self, ts: u64, drop: &str, blob: &str) -> Value {
        let sig = self.sign(&[
            "SCPT-LINK-MAIL-1",
            &self.handle,
            &ts.to_string(),
            drop,
            &sha256_hex(blob.as_bytes()),
        ]);
        json!({ "req": self.handle, "ts": ts, "drop": drop, "blob": blob, "sig": sig })
    }
}

/// The drop that is given to who may leave letters in this box
pub fn drop_of(box_name: &[u8; 32]) -> String {
    hex(&sha256(box_name))
}
