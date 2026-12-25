//! TOTP (RFC 6238): HMAC-SHA1, 6 digits, 30-second steps, like authenticator apps.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

pub const STEP: i64 = 30;
pub const DIGITS: u32 = 6;
/// Steps accepted before and after the current one, for clocks that are slightly off.
pub const TOLERANCE: i64 = 1;

pub fn generate_secret() -> [u8; 20] {
    let mut s = [0u8; 20];
    getrandom::fill(&mut s).expect("system random generator not available");
    s
}

pub fn step(now: i64) -> i64 {
    now.div_euclid(STEP)
}

/// HOTP code (RFC 4226) for a step.
pub fn code(secret: &[u8], step: i64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(&(step as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    n % 10u32.pow(DIGITS)
}

/// Verifies a code entered by the user. Returns the matching step, if it comes after
/// `last_step_used`: the same code does not work twice.
pub fn verify(secret: &[u8], entered: &str, now: i64, last_step_used: i64) -> Option<i64> {
    let entered: String = entered.chars().filter(|c| !c.is_whitespace()).collect();
    if entered.len() != DIGITS as usize || !entered.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u32 = entered.parse().ok()?;
    let current = step(now);
    (current - TOLERANCE..=current + TOLERANCE)
        .filter(|p| *p > last_step_used)
        .find(|p| {
            subtle::ConstantTimeEq::ct_eq(
                &code(secret, *p).to_be_bytes()[..],
                &value.to_be_bytes()[..],
            )
            .into()
        })
}

pub fn secret_base32(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

/// `otpauth://` URI for the QR code of authenticator apps.
pub fn uri(secret: &[u8], user: &str) -> String {
    let issuer = "opnsdash";
    format!(
        "otpauth://totp/{issuer}:{user}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP}",
        secret_base32(secret)
    )
}

/// QR code of the URI, as an SVG to show in the page.
pub fn qr_svg(uri: &str) -> String {
    let code = qrcode::QrCode::new(uri.as_bytes()).expect("otpauth URI too long for a QR code");
    code.render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build()
}

#[cfg(test)]
mod test {
    use super::*;

    // RFC 6238, appendix B, SHA1 (secret "12345678901234567890", 8 digits: here the last 6).
    const SECRET_RFC: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc_6238_vectors() {
        for (t, expected8) in [
            (59i64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            assert_eq!(code(SECRET_RFC, step(t)), expected8 % 1_000_000, "t={t}");
        }
    }

    #[test]
    fn accepts_the_current_step_and_its_neighbors() {
        let s = generate_secret();
        let now = 1_800_000_000;
        for delta in [-1i64, 0, 1] {
            let c = format!("{:06}", code(&s, step(now) + delta));
            assert_eq!(verify(&s, &c, now, 0), Some(step(now) + delta));
        }
        let far = format!("{:06}", code(&s, step(now) + 2));
        assert_eq!(verify(&s, &far, now, 0), None);
    }

    #[test]
    fn a_code_does_not_work_twice() {
        let s = generate_secret();
        let now = 1_800_000_000;
        let c = format!("{:06}", code(&s, step(now)));
        let used = verify(&s, &c, now, 0).unwrap();
        assert_eq!(verify(&s, &c, now + 5, used), None);
    }

    #[test]
    fn refuses_wrong_formats() {
        let s = generate_secret();
        for c in ["", "12345", "1234567", "abcdef", "12 34 5x"] {
            assert_eq!(verify(&s, c, 1_800_000_000, 0), None, "{c:?}");
        }
        let now = 1_800_000_000;
        let with_spaces = format!(
            "{:03} {:03}",
            code(&s, step(now)) / 1000,
            code(&s, step(now)) % 1000
        );
        assert!(verify(&s, &with_spaces, now, 0).is_some());
    }

    #[test]
    fn uri_and_qr() {
        let u = uri(SECRET_RFC, "alice");
        assert!(
            u.starts_with("otpauth://totp/opnsdash:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&")
        );
        assert!(qr_svg(&u).starts_with("<?xml"));
    }
}
