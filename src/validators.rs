pub fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0;
    let mut alt = false;
    for ch in digits.chars().rev() {
        let mut d = ch.to_digit(10).unwrap_or(0) as i64;
        if alt {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        alt = !alt;
    }
    sum % 10 == 0
}

pub fn iban_ok(raw: &str) -> bool {
    let s: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase();
    if !(15..=34).contains(&s.len()) {
        return false;
    }
    let r: String = format!("{}{}", &s[4..], &s[..4]);
    let mut num = String::new();
    for c in r.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else if let Some(v) = c.to_digit(36) {
            num.push_str(&v.to_string());
        } else {
            return false;
        }
    }
    num.parse::<u128>().map(|n| n % 97 == 1).unwrap_or(false)
}

fn mod11_10(digits: &str) -> bool {
    let chars: Vec<char> = digits.chars().collect();
    if chars.len() < 2 {
        return false;
    }
    let mut p: i64 = 10;
    for ch in &chars[..chars.len() - 1] {
        let s = (ch.to_digit(10).unwrap_or(0) as i64 + p) % 10;
        let s = if s == 0 { 10 } else { s };
        p = (2 * s) % 11;
    }
    (11 - p) % 10 == chars[chars.len() - 1].to_digit(10).unwrap_or(0) as i64
}

pub fn steuer_id_ok(raw: &str) -> bool {
    let d: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if d.len() != 11 || d.starts_with('0') {
        return false;
    }
    let head = &d[..10];
    let mut counts = std::collections::HashMap::new();
    for ch in head.chars() {
        *counts.entry(ch).or_insert(0usize) += 1;
    }
    let multi: Vec<usize> = counts.values().filter(|n| **n > 1).cloned().collect();
    multi.len() == 1 && (multi[0] == 2 || multi[0] == 3) && mod11_10(&d)
}

pub fn ust_id_ok(raw: &str) -> bool {
    let d: String = raw[2.min(raw.len())..]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    d.len() == 9 && !d.starts_with('0') && mod11_10(&d)
}

fn quersumme(p: i64) -> i64 {
    p / 10 + p % 10
}

pub fn kvnr_ok(s: &str, context_before: &str, context_after: &str) -> bool {
    let s = s.trim();
    let chars: Vec<char> = s.chars().collect();
    if chars.len() != 10 {
        return false;
    }
    let letter = (chars[0] as u32).saturating_sub(64);
    let mut digits = format!("{letter:02}");
    digits.extend(
        chars[1..9]
            .iter()
            .map(|c| c.to_string())
            .collect::<String>()
            .chars(),
    );
    let mut tot = 0i64;
    for (i, ch) in digits.chars().enumerate() {
        let w = 1 + (i % 2) as i64;
        tot += quersumme(ch.to_digit(10).unwrap_or(0) as i64 * w);
    }
    tot % 10 == chars[9].to_digit(10).unwrap_or(0) as i64
        && ctx_hit(context_before, context_after, KVNR_CTX)
}

pub fn rvnr_ok(raw: &str) -> bool {
    let s: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() != 12 {
        return false;
    }
    let dd =
        |r: std::ops::Range<usize>| -> u32 { s.get(r).and_then(|x| x.parse().ok()).unwrap_or(0) };
    if &s[..2] == "00" || dd(4..6) > 12 || dd(2..4) > 71 {
        return false;
    }
    let chars: Vec<char> = s.chars().collect();
    let letter = (chars[8] as u32).saturating_sub(64);
    let digits = format!("{}{letter:02}{}", &s[..8], &s[9..11]);
    let weights = [2i64, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1];
    let mut tot = 0i64;
    for (ch, w) in digits.chars().zip(weights) {
        tot += quersumme(ch.to_digit(10).unwrap_or(0) as i64 * w);
    }
    tot % 10 == chars[11].to_digit(10).unwrap_or(0) as i64
}

pub fn icao_ok(s: &str, context_before: &str, context_after: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() != 10 {
        return false;
    }
    let weights = [7i64, 3, 1];
    let mut tot = 0i64;
    for (i, c) in chars[..9].iter().enumerate() {
        let v = if c.is_ascii_digit() {
            c.to_digit(10).unwrap_or(0) as i64
        } else {
            (*c as i64) - 55
        };
        tot += v * weights[i % 3];
    }
    tot % 10 == chars[9].to_digit(10).unwrap_or(0) as i64
        && ctx_hit(context_before, context_after, AUSWEIS_CTX)
}

pub const KVNR_CTX: &[&str] = &[
    "versicher",
    "krankenkasse",
    "kvnr",
    "kv-nr",
    "kv-nummer",
    "gesundheitskarte",
    "egk",
    "health insurance",
    "insurance no",
    "insurance number",
    "insurance id",
];
pub const AUSWEIS_CTX: &[&str] = &[
    "ausweis",
    "reisepass",
    "pass-nummer",
    "passnummer",
    "pass-nr",
    "passport",
    "id-card",
    "id card",
    "identity card",
    "document no",
    "document number",
    "dokumentennummer",
    "idd<<",
    "p<d<<",
];

fn ctx_hit(before: &str, after: &str, words: &[&str]) -> bool {
    let hay = format!("{} {}", before.to_lowercase(), after.to_lowercase());
    words.iter().any(|w| hay.contains(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn() {
        assert!(luhn_ok("4111111111111111"));
        assert!(!luhn_ok("4111111111111112"));
    }

    #[test]
    fn iban() {
        assert!(iban_ok("DE89 3704 0044 0532 0130 00"));
        assert!(!iban_ok("DE00 3704 0044 0532 0130 00"));
    }

    #[test]
    fn steuer() {
        assert!(steuer_id_ok("26954371827")); // mod11,10 gueltig, eine Ziffer doppelt
        assert!(!steuer_id_ok("12345678901"));
    }

    #[test]
    fn ust() {
        assert!(ust_id_ok("DE136695976"));
        assert!(!ust_id_ok("DE100000000"));
    }
}
