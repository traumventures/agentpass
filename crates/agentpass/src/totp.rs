//! RFC 6238 TOTP codes from a stored secret.

use anyhow::{bail, Result};

/// The current RFC 6238 code for a TOTP secret: base32, or an
/// `otpauth://totp/…?secret=…` URI (SHA1 only; `digits` and `period` honoured).
pub fn code(secret: &[u8], unix_secs: u64) -> Result<String> {
    code_valid(secret, unix_secs).map(|(code, _)| code)
}

/// [`code`] and the seconds it stays valid.
pub fn code_valid(secret: &[u8], unix_secs: u64) -> Result<(String, u64)> {
    use hmac::{Hmac, Mac};
    let text = std::str::from_utf8(secret)
        .map_err(|_| anyhow::anyhow!("the TOTP field is not text"))?
        .trim();
    let (mut b32, mut digits, mut period) = (text, 6u32, 30u64);
    if let Some(rest) = text.strip_prefix("otpauth://") {
        let query = rest.split_once('?').map_or("", |(_, q)| q);
        b32 = "";
        for pair in query.split('&') {
            let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "secret" => b32 = val,
                "digits" => digits = val.parse().unwrap_or(0),
                "period" => period = val.parse().unwrap_or(0),
                "algorithm" if !val.eq_ignore_ascii_case("SHA1") => {
                    bail!("TOTP algorithm {val} is not supported (only SHA1)")
                }
                _ => {}
            }
        }
    }
    if !(6..=10).contains(&digits) || period == 0 {
        bail!("invalid TOTP parameters (digits 6 to 10, period above 0)");
    }
    let key = zeroize::Zeroizing::new(
        base32_decode(&b32.replace("%3D", "="))
            .ok_or_else(|| anyhow::anyhow!("the TOTP secret is not valid base32"))?,
    );
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key).expect("HMAC takes any key length");
    mac.update(&(unix_secs / period).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(hash[19] & 0x0f);
    let bin = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    let code = u64::from(bin) % 10u64.pow(digits);
    Ok((
        format!("{code:0width$}", width = digits as usize),
        period - unix_secs % period,
    ))
}

/// RFC 4648 base32, case-insensitive; spaces, dashes and padding ignored.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c.to_ascii_uppercase() {
            b' ' | b'-' | b'=' => continue,
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA1 seed "12345678901234567890".
    const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        let uri = format!("otpauth://totp/x?secret={SEED}&digits=8");
        for (t, want) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1234567890, "89005924"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(code(uri.as_bytes(), t).unwrap(), want);
        }
        assert_eq!(code(SEED.as_bytes(), 59).unwrap(), "287082");
        assert_eq!(code(SEED.to_lowercase().as_bytes(), 59).unwrap(), "287082");
    }

    #[test]
    fn rejects_bad_secrets() {
        assert!(code(b"not base32!", 0).is_err());
        assert!(code(b"otpauth://totp/x?secret=GEZDGNBV&algorithm=SHA256", 0).is_err());
        assert!(code(b"otpauth://totp/x?secret=GEZDGNBV&digits=3", 0).is_err());
    }

    #[test]
    fn base32_roundtrip_of_known_value() {
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw 6ytb oi").unwrap(), b"foobar");
        assert_eq!(base32_decode("1"), None);
    }
}
