//! Exact conversion of Bitcoin Core-style decimal ZEC amounts.
//!
//! serde_json is built with `arbitrary_precision`, so a JSON number keeps its
//! original text. Amounts are parsed from that text as fixed-point with at
//! most 8 decimals, never through `f64`, so `0.1` is exactly 10,000,000
//! zatoshis and `0.123456789` is rejected rather than rounded.

use serde_json::Value;
use zcash_protocol::value::Zatoshis;

pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// Parse a positive ZEC amount from a JSON number or numeric string.
pub fn parse_zec(v: &Value) -> Result<Zatoshis, String> {
    let text = match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => return Err("Amount is not a number or string".into()),
    };
    let z = parse_decimal(&text)?;
    if z == 0 {
        return Err("Amount must be greater than 0".into());
    }
    Zatoshis::from_u64(z).map_err(|_| "Amount out of range".into())
}

/// Parse a non-negative ZEC amount (zero allowed) from a JSON number, in
/// zatoshis: a fee argument, which may be `0`.
pub fn parse_zec_number_or_zero(v: &Value) -> Result<u64, String> {
    match v {
        Value::Number(n) => parse_decimal(&n.to_string()),
        _ => Err("Amount is not a number".into()),
    }
}

fn parse_decimal(text: &str) -> Result<u64, String> {
    let invalid = || format!("Invalid amount: {text}");
    if text.starts_with('-') {
        return Err("Amount out of range".into());
    }
    // Accept plain decimals and exponent forms (1e-8) by normalizing exponents.
    let (mantissa, exp) = match text.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().map_err(|_| invalid())?),
        None => (text, 0),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if int_part.is_empty() && frac_part.is_empty()
        || !int_part.chars().all(|c| c.is_ascii_digit())
        || !frac_part.chars().all(|c| c.is_ascii_digit())
    {
        return Err(invalid());
    }
    // digits * 10^(exp - frac_len) zatoshis-in-ZEC, scaled by 10^8.
    let digits = format!("{int_part}{frac_part}");
    let digits = digits.trim_start_matches('0');
    // i64 so that absurd exponents cannot overflow.
    let scale = i64::from(exp) + 8 - frac_part.len() as i64;
    if !(-64..=64).contains(&scale) {
        return Err("Amount out of range".into());
    }
    if digits.is_empty() {
        return Ok(0);
    }
    if scale < 0 {
        // Dropping digits is only allowed if they are all zero.
        let cut = (-scale) as usize;
        if cut > digits.len() || !digits[digits.len() - cut..].chars().all(|c| c == '0') {
            return Err("Invalid amount: more than 8 decimal places".into());
        }
        let kept = &digits[..digits.len() - cut];
        return finish(kept, 0);
    }
    finish(digits, scale as u32)
}

fn finish(digits: &str, zeros: u32) -> Result<u64, String> {
    if digits.is_empty() {
        return Ok(0);
    }
    if digits.len() as u32 + zeros > 16 {
        return Err("Amount out of range".into());
    }
    let base: u64 = digits.parse().map_err(|_| "Amount out of range".to_string())?;
    let z = base.checked_mul(10u64.pow(zeros)).ok_or("Amount out of range")?;
    if z > MAX_MONEY {
        return Err("Amount out of range".into());
    }
    Ok(z)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn z(v: Value) -> Result<u64, String> {
        parse_zec(&v).map(Zatoshis::into_u64)
    }

    fn num(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn exact_decimals() {
        assert_eq!(z(num("0.1")), Ok(10_000_000));
        assert_eq!(z(num("1")), Ok(100_000_000));
        assert_eq!(z(num("0.00000001")), Ok(1));
        assert_eq!(z(num("1.23456789")), Ok(123_456_789));
        assert_eq!(z(num("1.50000000000")), Ok(150_000_000));
        assert_eq!(z(num("1e-8")), Ok(1));
        assert_eq!(z(num("2.5E1")), Ok(2_500_000_000));
        assert_eq!(z(json!("0.3")), Ok(30_000_000));
        assert_eq!(z(num("21000000")), Ok(MAX_MONEY));
    }

    #[test]
    fn rejects_bad_amounts() {
        for bad in ["0", "0.0", "-1", "0.123456789", "21000000.00000001", "1e30", "1e2147483647", "1e-2147483648"] {
            assert!(z(num(bad)).is_err(), "{bad}");
        }
        for bad in [json!("abc"), json!(""), json!("1.2.3"), json!(true), json!(null), json!(".")] {
            assert!(z(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn fees_may_be_zero_but_only_numbers() {
        assert_eq!(parse_zec_number_or_zero(&num("0")), Ok(0));
        assert_eq!(parse_zec_number_or_zero(&num("0.0001")), Ok(10_000));
        for bad in [num("-0.0001"), num("0.123456789"), json!("0.0001"), json!(true), json!(null)] {
            assert!(parse_zec_number_or_zero(&bad).is_err(), "{bad}");
        }
    }
}
