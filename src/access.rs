//! Who may use the server: everybody, or who has a code. The codes are kept as hashes, the same as in the PHP server, so that a list
//! can move here as it is.

use crate::crypto::{same, sha256_hex};
use crate::settings::Settings;

pub fn hash(code: &str) -> String {
    sha256_hex(format!("scpt-code|{code}").as_bytes())
}

pub fn allowed(s: &Settings, sent: &str, now: u64) -> bool {
    if !s.code_required {
        return true;
    }
    if sent.is_empty() || sent.len() > 200 {
        return false;
    }
    let h = hash(sent);
    s.people.iter().any(|p| {
        same(p.code_hash.as_bytes(), h.as_bytes()) && !p.off && (p.expires == 0 || now < p.expires)
    })
}
