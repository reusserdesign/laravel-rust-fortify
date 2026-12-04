//! Time-based one-time passwords, the codes that authenticator apps show.

use std::fmt;

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::BoxFuture;

const PERIOD: i64 = 30;
const DIGITS: usize = 6;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Generates two-factor secrets and checks the codes that users' authenticator apps show, as
/// Fortify's `TwoFactorAuthenticationProvider` does. [`Totp`] is the default.
///
/// To use another provider, pass it to [`Fortify::two_factor_provider`](crate::Fortify::two_factor_provider).
pub trait TwoFactorProvider: Send + Sync + 'static {
    /// Returns a new secret of `length` characters.
    ///
    /// # Errors
    ///
    /// Fails when the operating system can't provide random bytes.
    fn generate_secret_key(&self, length: usize) -> laravel::Result<String>;

    /// Returns the `otpauth://` URL that an authenticator app scans to add `secret` for `holder`,
    /// such as the user's email address, at `company`, such as the application's name.
    fn qr_code_url(&self, company: &str, holder: &str, secret: &str) -> String;

    /// Whether `code` is valid for `secret` now.
    fn verify<'a>(&'a self, secret: &'a str, code: &'a str) -> BoxFuture<'a, laravel::Result<bool>>;
}

/// The [`TwoFactorProvider`] that Fortify uses by default: time-based one-time passwords
/// ([RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)) of 6 digits, renewed every 30
/// seconds and signed with HMAC-SHA1, which every authenticator app supports. Secrets are base32,
/// as Google Authenticator expects.
///
/// `verify` accepts each code once: a code that passed is refused until it expires, so someone
/// who sees a code being typed can't use it again. It remembers used codes in the default cache
/// store.
#[derive(Debug, Clone, Copy)]
pub struct Totp {
    window: u32,
}

impl Default for Totp {
    fn default() -> Self {
        Self { window: 1 }
    }
}

impl Totp {
    /// The provider, accepting codes from one 30-second period before or after the current one,
    /// for clocks that drift.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept codes from `window` 30-second periods before and after the current one. `0`
    /// accepts the current period's code only.
    #[must_use]
    pub const fn window(mut self, window: u32) -> Self {
        self.window = window;
        self
    }

    /// The code for `secret` at the Unix time `seconds`, as an authenticator app shows it. Tests
    /// use it to answer a two-factor challenge:
    ///
    /// ```
    /// use laravel_fortify::Totp;
    ///
    /// assert_eq!(Totp::code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap(), "287082");
    /// ```
    ///
    /// # Errors
    ///
    /// Fails when `secret` isn't base32.
    pub fn code(secret: &str, seconds: i64) -> laravel::Result<String> {
        Ok(hotp(&decode_base32(secret)?, seconds.div_euclid(PERIOD)))
    }

    /// The code for `secret` now, by the application's clock, so tests that travel in time get
    /// the code for their time.
    ///
    /// # Errors
    ///
    /// Fails when `secret` isn't base32.
    pub fn current_code(secret: &str) -> laravel::Result<String> {
        Self::code(secret, laravel::now().timestamp().as_second())
    }
}

impl TwoFactorProvider for Totp {
    fn generate_secret_key(&self, length: usize) -> laravel::Result<String> {
        let length = if length == 0 { 16 } else { length };
        let mut random = vec![0; length];
        getrandom::fill(&mut random).map_err(|error| laravel::abort_with(500, error.to_string()))?;

        Ok(random
            .into_iter()
            .map(|byte| char::from(BASE32[usize::from(byte & 31)]))
            .collect())
    }

    fn qr_code_url(&self, company: &str, holder: &str, secret: &str) -> String {
        format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}",
            encode(company),
            encode(holder),
            encode(secret),
            encode(company),
        )
    }

    fn verify<'a>(&'a self, secret: &'a str, code: &'a str) -> BoxFuture<'a, laravel::Result<bool>> {
        Box::pin(async move {
            let code = code.trim();
            if code.len() != DIGITS || !code.bytes().all(|byte| byte.is_ascii_digit()) {
                return Ok(false);
            }
            let key = decode_base32(secret)?;

            let window = i64::from(self.window);
            let now = laravel::now().timestamp().as_second().div_euclid(PERIOD);
            let matches = (now - window..=now + window)
                .any(|counter| bool::from(hotp(&key, counter).as_bytes().ct_eq(code.as_bytes())));
            if !matches {
                return Ok(false);
            }

            // Remember the code until it expires, atomically, so a second request with it fails
            // even when both arrive at once...
            let digest = Sha256::digest(format!("{secret}|{code}"));
            let used = format!("fortify.2fa_codes.{}", hex(&digest[..16]));
            let lifetime = std::time::Duration::from_secs(u64::try_from((2 * window + 1) * PERIOD).unwrap_or(u64::MAX));

            laravel::cache::add(&used, now, lifetime).await
        })
    }
}

/// The HMAC-based one-time password for `counter` ([RFC 4226](https://datatracker.ietf.org/doc/html/rfc4226)).
fn hotp(key: &[u8], counter: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(&counter.to_be_bytes());
    let sum = mac.finalize().into_bytes();

    let offset = usize::from(sum[sum.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([sum[offset], sum[offset + 1], sum[offset + 2], sum[offset + 3]]) & 0x7fff_ffff;

    format!("{:0DIGITS$}", value % 1_000_000)
}

/// Decodes a secret leniently, as authenticator apps do: case, spaces, dashes, and padding don't
/// matter, and a partial last byte is dropped.
fn decode_base32(secret: &str) -> laravel::Result<Vec<u8>> {
    let mut key = Vec::new();
    let (mut buffer, mut bits) = (0u64, 0u32);
    for character in secret.bytes().map(|byte| byte.to_ascii_uppercase()) {
        if matches!(character, b' ' | b'=' | b'-') {
            continue;
        }
        let Some(value) = BASE32.iter().position(|&letter| letter == character) else {
            return Err(laravel::abort_with(500, "The two-factor secret isn't base32."));
        };
        buffer = (buffer << 5) | value as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((buffer >> bits) as u8);
        }
    }
    if key.is_empty() {
        return Err(laravel::abort_with(500, "The two-factor secret is empty."));
    }

    Ok(key)
}

/// Percent-encodes `text` for a URL, keeping only unreserved characters.
fn encode(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            use fmt::Write;
            let _ = write!(text, "{byte:02x}");
            text
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The SHA-1 test vectors of RFC 6238, whose secret is "12345678901234567890" in base32.
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn codes_match_the_rfc_test_vectors() {
        for (seconds, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(Totp::code(SECRET, seconds).unwrap(), code);
        }
    }

    #[test]
    fn secrets_decode_leniently() {
        assert_eq!(
            decode_base32("gezd gnbv-gy3t qojq====").unwrap(),
            decode_base32("GEZDGNBVGY3TQOJQ").unwrap()
        );
        assert!(decode_base32("not base32!").is_err());
        assert!(decode_base32("").is_err());
    }

    #[test]
    fn secrets_are_base32_of_the_length_asked_for() {
        let secret = Totp::new().generate_secret_key(32).unwrap();

        assert_eq!(secret.len(), 32);
        assert!(secret.bytes().all(|byte| BASE32.contains(&byte)));
        assert_eq!(Totp::new().generate_secret_key(0).unwrap().len(), 16);
    }

    #[test]
    fn qr_code_urls_name_the_company_and_holder() {
        let url = Totp::new().qr_code_url("Acme Inc", "taylor@laravel.com", "SECRET");

        assert_eq!(
            url,
            "otpauth://totp/Acme%20Inc:taylor%40laravel.com?secret=SECRET&issuer=Acme%20Inc&algorithm=SHA1&digits=6&period=30"
        );
    }
}
