#![allow(dead_code)]

use laravel_passkeys::webauthn::{base64url, from_base64url};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::OsRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const ORIGIN: &str = "http://localhost";
/// Apple Passwords.
pub const AAGUID: [u8; 16] = [
    0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57, 0xd7, 0xbd,
];

/// A software authenticator: a P-256 key that registers passkeys and signs logins as a platform
/// authenticator does.
pub struct Authenticator {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    pub counter: u32,
    pub user_handle: Vec<u8>,
    pub origin: String,
}

impl Default for Authenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl Authenticator {
    pub fn new() -> Self {
        let mut credential_id = vec![0; 16];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut credential_id);

        Self {
            key: SigningKey::random(&mut OsRng),
            credential_id,
            counter: 0,
            user_handle: Vec::new(),
            origin: ORIGIN.to_owned(),
        }
    }

    pub fn id(&self) -> String {
        base64url(&self.credential_id)
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    fn rp_id_hash(rp_id: &str) -> Vec<u8> {
        Sha256::digest(rp_id.as_bytes()).to_vec()
    }

    /// Answers `navigator.credentials.create` with `options`, as `toJSON` encodes the result.
    pub fn register(&mut self, options: &Value) -> Value {
        self.user_handle = from_base64url(options["user"]["id"].as_str().unwrap()).unwrap();
        let client_data = self.client_data("webauthn.create", options);

        let point = self.key.verifying_key().to_encoded_point(false);
        let cose = map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), bytes(point.x().unwrap())),
            (int(-3), bytes(point.y().unwrap())),
        ]);
        let mut auth_data = Self::rp_id_hash(options["rp"]["id"].as_str().unwrap());
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10 | 0x40);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&AAGUID);
        auth_data.extend_from_slice(&u16::try_from(self.credential_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose);

        let attestation = map(vec![
            (text("fmt"), text("none")),
            (text("attStmt"), map(Vec::new())),
            (text("authData"), bytes(&auth_data)),
        ]);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url(&client_data),
                "attestationObject": base64url(&attestation),
                "transports": ["internal", "hybrid"],
            },
        })
    }

    /// Answers `navigator.credentials.get` with `options`, as `toJSON` encodes the result.
    pub fn sign(&mut self, options: &Value) -> Value {
        self.counter += 1;
        let client_data = self.client_data("webauthn.get", options);
        let mut auth_data = Self::rp_id_hash(options["rpId"].as_str().unwrap());
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());

        let mut message = auth_data.clone();
        message.extend_from_slice(&Sha256::digest(&client_data));
        let signature: Signature = self.key.sign(&message);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url(&client_data),
                "authenticatorData": base64url(&auth_data),
                "signature": base64url(signature.to_der().as_bytes()),
                "userHandle": base64url(&self.user_handle),
            },
        })
    }
}

// A minimal CBOR encoder, for the authenticator...

fn head(major: u8, value: u64) -> Vec<u8> {
    match value {
        0..=23 => vec![major << 5 | u8::try_from(value).unwrap()],
        24..=0xff => vec![major << 5 | 24, u8::try_from(value).unwrap()],
        _ => {
            let mut encoded = vec![major << 5 | 25];
            encoded.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
            encoded
        }
    }
}

fn int(value: i64) -> Vec<u8> {
    if value >= 0 {
        head(0, value.unsigned_abs())
    } else {
        head(1, (-1 - value).unsigned_abs())
    }
}

fn bytes(value: &[u8]) -> Vec<u8> {
    [head(2, value.len() as u64), value.to_vec()].concat()
}

fn text(value: &str) -> Vec<u8> {
    [head(3, value.len() as u64), value.as_bytes().to_vec()].concat()
}

fn map(entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    let mut encoded = head(5, entries.len() as u64);
    for (key, value) in entries {
        encoded.extend(key);
        encoded.extend(value);
    }
    encoded
}
