// SPDX-License-Identifier: Apache-2.0
//! What the guard found, for the family's report page. One line of JSON per mail or refusal, in the file GUARD_REPORT
//! on the host. Only fixed words and counts go in, never a value, a sender or a word from her mail. The agent cannot
//! write here, so a hijacked one cannot fake or empty the report.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

const DAYS: u64 = 60;
const MOST_LINES: usize = 20_000;
/// A hijacked agent can knock thousands of times in a minute. That may not push what was found in her mail out of the report.
const REFUSALS: usize = 5_000;
const AN_HOUR: usize = 300;

struct Book {
    path: String,
    file: std::fs::File,
    seen: HashSet<String>,
    lines: usize,
    hour: (u64, usize), // refusals written down in this hour
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The file without the lines that are too old. Of the refusals only the newest stay.
fn tidy(path: &str) -> Option<(std::fs::File, Vec<Value>)> {
    let since = now().saturating_sub(DAYS * 86_400);
    let old: Vec<Value> = std::fs::read_to_string(path).unwrap_or_default().lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["t"].as_u64().is_some_and(|t| t >= since))
        .collect();
    let refusals = |v: &Value| v.get("refused").is_some();
    let (mut no, mut mails) = (old.iter().filter(|v| refusals(v)).count().saturating_sub(REFUSALS), 0);
    mails += old.iter().filter(|v| !refusals(v)).count().saturating_sub(MOST_LINES - 2 * REFUSALS);
    let kept: Vec<Value> = old.into_iter().filter(|v| {
        let extra = if refusals(v) { &mut no } else { &mut mails };
        let keep = *extra == 0;
        *extra = extra.saturating_sub(1);
        keep
    }).collect();
    // First a new file, so a crash or a reader never meets half of it.
    let new = format!("{path}.new");
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create(true).truncate(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    file.open(&new).ok()?.write_all(kept.iter().map(|v| format!("{v}\n")).collect::<String>().as_bytes()).ok()?;
    std::fs::rename(&new, path).ok()?;
    Some((std::fs::OpenOptions::new().append(true).open(path).ok()?, kept))
}

impl Book {
    fn open(path: &str) -> Option<Self> {
        let (file, old) = tidy(path)?;
        let seen = old.iter().filter_map(|v| v["mail"].as_str().map(String::from)).collect();
        Some(Self { path: path.into(), file, seen, lines: old.len(), hour: (0, 0) })
    }

    fn add(&mut self, line: &Value) {
        if self.lines >= MOST_LINES {
            let Some((file, old)) = tidy(&self.path) else { return };
            (self.file, self.lines) = (file, old.len());
        }
        self.lines += 1;
        let _ = writeln!(self.file, "{line}"); // the report is a help, never a reason to stop the guard
    }

    fn mail(&mut self, id: &str, found: &BTreeMap<&'static str, u32>) {
        if self.seen.insert(id.to_string()) {
            self.add(&json!({"t": now(), "mail": id, "found": found}));
        }
    }

    fn refused(&mut self, code: &str, to: &str) {
        let hour = now() / 3600;
        if self.hour.0 != hour { self.hour = (hour, 0); }
        self.hour.1 += 1;
        if self.hour.1 <= AN_HOUR { self.add(&json!({"t": now(), "refused": code, "to": to})); }
    }
}

fn book() -> Option<&'static Mutex<Book>> {
    static BOOK: OnceLock<Option<Mutex<Book>>> = OnceLock::new();
    BOOK.get_or_init(|| Book::open(&std::env::var("GUARD_REPORT").ok().filter(|p| !p.is_empty())?).map(Mutex::new)).as_ref()
}

/// One mail, the first time it is read.
pub(crate) fn mail(id: &str, found: &BTreeMap<&'static str, u32>) {
    let plain = (1..=60).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !plain || found.is_empty() { return; }
    let Some(book) = book() else { return };
    book.lock().expect("report lock").mail(id, found);
}

/// Something the agent tried to send and the guard refused.
pub(crate) fn refused(code: &str, path: &str) {
    let to = match path {
        "/alert" | "/answer" | "/week" | "/checked" | "/bad" => "family",
        "/v1/chat/completions" => "model",
        p if p.starts_with("/calendar/") => "calendar",
        p if p.starts_with("/gmail/") => "mail",
        _ => "other",
    };
    if let Some(book) = book() {
        book.lock().expect("report lock").refused(code, to);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hijacked_agent_cannot_push_anything_out_of_the_report() {
        let path = std::env::temp_dir().join(format!("report-{}.jsonl", std::process::id()));
        let path = path.to_str().unwrap();
        let _ = std::fs::remove_file(path);
        let found = BTreeMap::from([("hidden_orders", 1)]);
        let mut book = Book::open(path).unwrap();
        book.mail("mailbox-i1", &found);
        book.refused("tripwire", "other");
        for _ in 0..50_000 { book.refused("private_shape", "other"); }
        // The same over many days.
        for _ in 0..30_000 { book.add(&json!({"t": now(), "refused": "private_shape", "to": "other"})); }
        book.mail("mailbox-i2", &found);
        drop(book);
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains("mailbox-i1") && text.contains("mailbox-i2") && text.lines().count() <= MOST_LINES);
        let mut again = Book::open(path).unwrap();
        again.mail("mailbox-i1", &found);
        drop(again);
        assert_eq!(std::fs::read_to_string(path).unwrap().matches("mailbox-i1").count(), 1);
        let _ = std::fs::remove_file(path);
    }
}
