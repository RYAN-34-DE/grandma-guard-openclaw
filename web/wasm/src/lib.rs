//! The browser page's door to the guard. The modules below are the middleware's own source files, not copies.
#![allow(dead_code, unused_imports)]

#[path = "../../../middleware/src/guard.rs"]
mod guard;
#[path = "../../../middleware/src/hide.rs"]
mod hide;
/// The family's report is a file on the host. A browser has none, so nothing is written here.
mod report {
    use std::collections::BTreeMap;
    pub(crate) fn mail(_id: &str, _found: &BTreeMap<&'static str, u32>) {}
    pub(crate) fn refused(_code: &str, _path: &str) {}
}
#[path = "../../../middleware/src/seen.rs"]
mod seen;

use serde_json::json;

fn give(s: String) -> *mut u8 {
    let mut b = s.into_bytes();
    let len = b.len() as u32;
    let mut out = len.to_le_bytes().to_vec();
    out.append(&mut b);
    let p = out.as_mut_ptr();
    std::mem::forget(out);
    p
}

unsafe fn take<'a>(p: *const u8, len: usize) -> &'a str {
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(p, len) }).unwrap_or("")
}

#[unsafe(no_mangle)]
pub extern "C" fn room(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// What the AI would be allowed to read of this mail text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn read_as_ai(p: *const u8, len: usize) -> *mut u8 {
    let text = unsafe { take(p, len) };
    let mut c = guard::Counts::default();
    let out = guard::redact_text(text, true, &mut c);
    let tricks: serde_json::Map<String, serde_json::Value> = c.tricks.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
    give(json!({"text": out, "card": c.card, "ssn": c.ssn, "account": c.account, "code": c.code, "hidden": c.hidden, "link": c.link, "tricks": tricks}).to_string())
}

/// Would the guard let this outgoing text leave for a place the family did not choose?
#[unsafe(no_mangle)]
pub unsafe extern "C" fn may_leave(p: *const u8, len: usize) -> *mut u8 {
    let text = unsafe { take(p, len) };
    let o = guard::tripwire(text.as_bytes());
    give(json!({"refused": o.denied}).to_string())
}
