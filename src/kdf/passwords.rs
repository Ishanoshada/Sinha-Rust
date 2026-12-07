//! Password strength estimates and pronounceable passphrase generation.
//! Direct port of `sinha/kdf/passwords.py`.

use rand::RngCore;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct WeakPasswordError(pub String);

const COMMON: &[&str] = &[
    "password", "passw0rd", "qwerty", "letmein", "admin", "welcome", "login", "iloveyou",
    "monkey", "dragon", "master", "sinha", "sinhala", "ishan", "srilanka", "colombo",
    "kandy", "hello", "world", "secret", "krishto", "abc", "test", "user", "root",
    "troubador", "correct", "horse", "battery", "staple", "football", "cricket",
    "freedom", "whatever", "shadow", "sunshine", "princess",
    "1234", "0000", "1111", "2024", "2025", "2026", "love", "asdf", "zxcv",
];

const ROWS: [&str; 4] = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"];
const CONS: &str = "bdghjklmnprstvyz";
const VOW: &str = "aeiou";

fn syllables() -> &'static [String] {
    use std::sync::OnceLock;
    static SYL: OnceLock<Vec<String>> = OnceLock::new();
    SYL.get_or_init(|| {
        let mut out = Vec::with_capacity(CONS.len() * VOW.len());
        for c in CONS.chars() {
            for v in VOW.chars() {
                out.push(format!("{}{}", c, v));
            }
        }
        out
    })
}

fn syl_bits() -> f64 {
    (syllables().len() as f64).log2()
}

/// 1:1 lowercase mapping (first char of Unicode case folding), matching the
/// Python code's assumption that `password.lower()` keeps the same length.
fn lower_1to1(s: &str) -> String {
    s.chars().map(|c| c.to_lowercase().next().unwrap_or(c)).collect()
}

fn leet_translate(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '@' => 'a',
            '$' => 's',
            '!' => 'i',
            other => other,
        })
        .collect()
}

fn kbd_adjacent(a: char, b: char) -> bool {
    for row in ROWS.iter() {
        if let (Some(ia), Some(ib)) = (row.find(a), row.find(b)) {
            // `find` returns a byte offset but ROWS is pure ASCII so this
            // equals the character index.
            if (ia as i64 - ib as i64).abs() == 1 {
                return true;
            }
        }
    }
    false
}

/// Does `flat` match `(?:[CONS][VOW])+` entirely (fullmatch)?
fn is_syllable_pattern(flat: &str) -> bool {
    if flat.is_empty() || flat.chars().count() % 2 != 0 {
        return false;
    }
    let chars: Vec<char> = flat.chars().collect();
    for pair in chars.chunks(2) {
        if pair.len() != 2 {
            return false;
        }
        if !CONS.contains(pair[0]) || !VOW.contains(pair[1]) {
            return false;
        }
    }
    true
}

/// Estimate password entropy in bits using a conservative heuristic.
pub fn estimate_entropy(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }
    let flat: String = password
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if flat.chars().count() >= 6 && flat.chars().count() % 2 == 0 && is_syllable_pattern(&flat) {
        let chars: Vec<char> = flat.chars().collect();
        let syllables: Vec<String> = chars.chunks(2).map(|c| c.iter().collect()).collect();
        let distinct: std::collections::HashSet<&String> = syllables.iter().collect();
        let distinct_count = distinct.len();
        return distinct_count as f64 * syl_bits() + (syllables.len() - distinct_count) as f64 * 0.5;
    }

    let lowered = lower_1to1(password);
    let mut low: Vec<char> = leet_translate(&lowered).chars().collect();
    let password_chars: Vec<char> = password.chars().collect();
    debug_assert_eq!(low.len(), password_chars.len());

    let mut bits = 0.0f64;
    let mut common_sorted: Vec<&str> = COMMON.to_vec();
    common_sorted.sort_by_key(|w| std::cmp::Reverse(w.len()));
    for word in common_sorted {
        let word_chars: Vec<char> = word.chars().collect();
        loop {
            let low_string: String = low.iter().collect();
            if let Some(byte_pos) = low_string.find(word) {
                // Convert byte offset to char offset (word is ASCII so this
                // is safe/simple either way).
                let char_pos = low_string[..byte_pos].chars().count();
                for k in 0..word_chars.len() {
                    low[char_pos + k] = '\u{0}';
                }
                bits += 7.0;
            } else {
                break;
            }
        }
    }

    let mut pool: i32 = 0;
    if password.chars().any(|c| ('a'..='z').contains(&c)) {
        pool += 26;
    }
    if password.chars().any(|c| ('A'..='Z').contains(&c)) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if password.chars().any(|c| c.is_ascii() && !c.is_alphanumeric()) {
        pool += 33;
    }
    if password.chars().any(|c| (c as u32) > 127) {
        pool += 64;
    }
    let base = (pool.max(2) as f64).log2();

    let mut seen: std::collections::HashSet<char> = std::collections::HashSet::new();
    for (i, &ch) in password_chars.iter().enumerate() {
        if low[i] == '\u{0}' {
            continue;
        }
        let mut bits_per_char = base;
        let previous = if i > 0 {
            password_chars[i - 1].to_lowercase().next().unwrap_or(password_chars[i - 1])
        } else {
            '\u{0}'
        };
        let lowered_ch = ch.to_lowercase().next().unwrap_or(ch);
        if i > 0 && lowered_ch == previous {
            bits_per_char = 0.3;
        } else if i > 0
            && ((lowered_ch as i64 - previous as i64).abs() == 1 || kbd_adjacent(lowered_ch, previous))
        {
            bits_per_char = 1.5;
        } else if seen.contains(&ch) {
            bits_per_char = base * 0.5;
        }
        seen.insert(ch);
        bits += bits_per_char;
    }
    bits
}

/// Format expected brute-force crack time for `bits` at `guesses_per_sec`.
pub fn crack_time(bits: f64, guesses_per_sec: f64) -> String {
    let seconds = 2f64.powf((bits - 1.0).max(0.0)) / guesses_per_sec;
    let units: [(&str, f64); 4] = [
        ("years", 31_557_600.0),
        ("days", 86_400.0),
        ("hours", 3600.0),
        ("minutes", 60.0),
    ];
    for (unit, size) in units {
        if seconds >= size {
            let amount = seconds / size;
            return if amount < 1e12 {
                format_sig3(amount, unit)
            } else {
                format!("{:.1e} {}", amount, unit)
            };
        }
    }
    format_sig3(seconds, "seconds")
}

/// Mimic Python's `f"{amount:,.3g}"`: 3 significant digits, grouped thousands.
fn format_sig3(amount: f64, unit: &str) -> String {
    let s = format_g(amount, 3);
    format!("{} {}", group_thousands(&s), unit)
}

fn format_g(value: f64, sig: usize) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    let magnitude = value.abs().log10().floor() as i32;
    let decimals = (sig as i32 - 1 - magnitude).max(0) as usize;
    let mut s = format!("{:.*}", decimals, value);
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    s
}

fn group_thousands(s: &str) -> String {
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i.to_string(), Some(f.to_string())),
        None => (s.to_string(), None),
    };
    let neg = int_part.starts_with('-');
    let digits = if neg { &int_part[1..] } else { &int_part[..] };
    let mut grouped = String::new();
    for (i, c) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(c);
    }
    let grouped: String = grouped.chars().rev().collect();
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    out.push_str(&grouped);
    if let Some(f) = frac_part {
        out.push('.');
        out.push_str(&f);
    }
    out
}

fn rand_below(n: u32) -> u32 {
    let limit = 256 - 256 % n;
    loop {
        let mut byte = [0u8; 1];
        rand::rngs::OsRng.fill_bytes(&mut byte);
        let byte = byte[0] as u32;
        if byte < limit {
            return byte % n;
        }
    }
}

/// Generate a pronounceable passphrase with at least `bits` of entropy.
pub fn generate_passphrase(bits: f64, per_word: usize) -> String {
    let syl = syllables();
    let count = (bits / syl_bits()).ceil() as usize;
    let chosen: Vec<&String> = (0..count).map(|_| &syl[rand_below(syl.len() as u32) as usize]).collect();
    chosen
        .chunks(per_word)
        .map(|chunk| chunk.iter().map(|s| s.as_str()).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_password_zero_entropy() {
        assert_eq!(estimate_entropy(""), 0.0);
    }

    #[test]
    fn crack_time_units() {
        assert!(crack_time(10.0, 1e6).contains("seconds"));
        assert!(crack_time(28.0, 1e6).contains("minutes"));
        assert!(crack_time(34.0, 1e6).contains("hours"));
        assert!(crack_time(39.0, 1e6).contains("days"));
        assert!(crack_time(128.0, 1e6).contains("years"));
    }

    #[test]
    fn passphrase_words_are_short() {
        let phrase = generate_passphrase(128.0, 3);
        for word in phrase.split(' ') {
            assert!(word.len() <= 6);
        }
    }

    #[test]
    fn entropy_bounds() {
        let cases: [(&str, f64, f64); 4] = [
            ("a", 0.0, 10.0),
            ("password", 0.0, 15.0),
            ("password123", 0.0, 64.0),
            ("MySecret123!", 20.0, 60.0),
        ];
        for (pw, lo, hi) in cases {
            let bits = estimate_entropy(pw);
            assert!(bits >= lo, "{pw}: {bits} < {lo}");
            assert!(bits <= hi, "{pw}: {bits} > {hi}");
        }
    }
}
