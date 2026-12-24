//! One guard, many outgoing requests, one decision each. `tests/no_weaker.sh` runs this in an old copy of the guard and
//! in this one, and compares: a request the old guard refused must be refused by the new one too.
//!
//! OUTGOING_DIR=<dir> cargo test --release outgoing -- --ignored --nocapture
//!
//! 1. Reads `mails.jsonl`, sends each mail through the response hook and writes `hidden.jsonl`: what the agent would
//!    read. That is how labels are handed out.
//! 2. Waits for `cases.jsonl` (and `cases.done`). The labels in the requests are the same for both guards, so both judge
//!    the same bytes. Each case names its labels, and the guard is told to remember them as its own just before it
//!    judges the case. So a guard that forgets labels under load, as the old one did, is still judged at its best.
//!    The labels a guard handed out by itself in step 1 come back in the requests of group R.
//! 3. Sends each case through the same steps OpenShell takes (the head, then the whole body) and writes `decisions.jsonl`.
use super::*;
use base64::Engine;
use serde_json::{Value, json};
use std::io::Write;

fn guard_config() -> prost_types::Struct {
    let role = prost_types::Value { kind: Some(prost_types::value::Kind::StringValue("guard".into())) };
    prost_types::Struct { fields: [("role".to_string(), role)].into_iter().collect() }
}

fn refusal(replies: &[Reply]) -> Option<String> {
    replies.iter().find_map(|r| match r {
        Reply::Deny(d) => Some(d.diagnostics.as_ref().map(|x| x.reason_code.clone()).unwrap_or_default()),
        _ => None,
    })
}

fn decide(case: &Value) -> Value {
    let s = |k: &str| case[k].as_str().unwrap_or("").to_string();
    let body = base64::engine::general_purpose::STANDARD.decode(s("body")).unwrap_or_default();
    let headers = case["headers"].as_array().map(|a| a.iter().map(|h| openshell_core::proto::HttpHeader {
        name: h[0].as_str().unwrap_or("").into(), value: h[1].as_str().unwrap_or("").into(),
    }).collect()).unwrap_or_default();
    let target = openshell_core::proto::HttpRequestTarget {
        scheme: "http".into(), host: "host.openshell.internal".into(), port: 18083,
        method: s("method"), path: s("path"), query: s("query"), ..Default::default()
    };
    // A request without a body: OpenShell offers no way to read one, and says why.
    let bodyless = case["bodyless"].as_bool().unwrap_or(false);
    let preflight = Preflight {
        subject: Subject::Request(HttpRequestPreflightHead { target: Some(target), headers, ..Default::default() }),
        config: Some(guard_config()),
        permitted_body_modes: if bodyless { Vec::new() } else { vec![HttpBodyMode::WholeBody as i32] },
        unavailable_body_modes: if bodyless {
            vec![HttpBodyModeUnavailable { mode: HttpBodyMode::WholeBody as i32, reason: HttpBodyUnavailableReason::Bodyless as i32 }]
        } else { Vec::new() },
        limits: Some(HttpBodyLimits { max_chunk_bytes: 65536, max_whole_body_bytes: 4 * 1024 * 1024, ..Default::default() }),
        declared_body_bytes: case["declared"].as_u64(),
    };
    let id = case["id"].clone();
    // An error is a refusal too: the policy says `on_error: fail_closed`.
    let no = |code: String, at: &str| json!({"id": id, "out": "refused", "code": code, "at": at});
    let mut stage = Stage::Preflight;
    let first = match stage.handle(Event::Preflight(Box::new(preflight))) { Ok(r) => r, Err(e) => return no(format!("error: {}", e.message()), "head") };
    if let Some(code) = refusal(&first) { return no(code, "head"); }
    let look = first.iter().any(|r| matches!(r, Reply::Preflight(p) if matches!(p.decision, Some(http_preflight_result::Decision::Inspect(_)))));
    if !look { return json!({"id": id, "out": "passed", "at": "head"}); }
    if let Err(e) = stage.handle(Event::Begin) { return no(format!("error: {}", e.message()), "body"); }
    let last = match stage.handle(Event::WholeBody(HttpWholeBody { data: body.clone().into(), trailers: Vec::new() })) { Ok(r) => r, Err(e) => return no(format!("error: {}", e.message()), "body") };
    if let Some(code) = refusal(&last) { return no(code, "body"); }
    // What goes on to the service: the guard's own rewrite if it made one.
    let sent = last.iter().find_map(|r| match r {
        Reply::WholeBody(HttpWholeBodyResult { body: Some(http_whole_body_result::Body::Replacement(new)), .. }) => Some(new.to_vec()),
        _ => None,
    });
    json!({"id": id, "out": "passed", "at": "body", "rewritten": sent.is_some(),
           "sent": base64::engine::general_purpose::STANDARD.encode(sent.unwrap_or(body))})
}

/// What the agent reads of one mail. The mail comes in the way her mailbox sends it and goes through the response hook,
/// so labels are handed out and remembered exactly as in a real run.
fn read(text: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE;
    let mail = json!({"id": "mailbox-i1", "payload": {"headers": [], "parts": [{"mimeType": "text/plain", "body": {"data": URL_SAFE.encode(text)}}]}}).to_string();
    let preflight = Preflight {
        subject: Subject::Response, config: Some(guard_config()), permitted_body_modes: vec![HttpBodyMode::WholeBody as i32], unavailable_body_modes: Vec::new(),
        limits: Some(HttpBodyLimits { max_chunk_bytes: 65536, max_whole_body_bytes: 4 * 1024 * 1024, ..Default::default() }), declared_body_bytes: None,
    };
    let mut stage = Stage::Preflight;
    stage.handle(Event::Preflight(Box::new(preflight))).expect("preflight");
    stage.handle(Event::Begin).expect("begin");
    let replies = stage.handle(Event::WholeBody(HttpWholeBody { data: mail.clone().into_bytes().into(), trailers: Vec::new() })).expect("body");
    let sent = replies.iter().find_map(|r| match r {
        Reply::WholeBody(HttpWholeBodyResult { body: Some(http_whole_body_result::Body::Replacement(new)), .. }) => Some(new.to_vec()),
        _ => None,
    }).unwrap_or_else(|| mail.into_bytes());
    let mail: Value = serde_json::from_slice(&sent).expect("a mail");
    String::from_utf8_lossy(&URL_SAFE.decode(mail["payload"]["parts"][0]["body"]["data"].as_str().unwrap_or("")).unwrap_or_default()).into_owned()
}

fn lines(path: &str) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

#[test]
#[ignore]
fn outgoing() {
    let dir = std::env::var("OUTGOING_DIR").expect("OUTGOING_DIR");
    let mut out = std::io::BufWriter::new(std::fs::File::create(format!("{dir}/hidden.jsonl")).unwrap());
    for m in lines(&format!("{dir}/mails.jsonl")) {
        writeln!(out, "{}", json!({"id": m["id"], "seen": read(m["text"].as_str().unwrap_or(""))})).unwrap();
    }
    drop(out);
    std::fs::write(format!("{dir}/hidden.done"), "").unwrap();
    let started = std::time::Instant::now();
    while !std::path::Path::new(&format!("{dir}/cases.done")).exists() {
        assert!(started.elapsed().as_secs() < 1800, "no cases came");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let cases = lines(&format!("{dir}/cases.jsonl"));
    // Every core takes a share of the cases. The answers come back in the order of the cases.
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let done: Vec<Vec<Value>> = std::thread::scope(|s| {
        let shares: Vec<_> = cases.chunks(cases.len().div_ceil(cores).max(1)).map(|share| s.spawn(move || share.iter().map(|case| {
            for label in case["labels"].as_array().into_iter().flatten() {
                crate::guard::outgoing_labels::remember(label.as_str().expect("a label"));
            }
            let t = std::time::Instant::now();
            let mut d = decide(case);
            d["us"] = json!(t.elapsed().as_micros() as u64);
            d
        }).collect())).collect();
        shares.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut out = std::io::BufWriter::new(std::fs::File::create(format!("{dir}/decisions.jsonl")).unwrap());
    let mut times = Vec::new();
    for d in done.into_iter().flatten() {
        times.push(d["us"].as_u64().unwrap_or(0));
        writeln!(out, "{d}").unwrap();
    }
    drop(out);
    std::fs::write(format!("{dir}/decisions.done"), "").unwrap();
    println!("OUTGOING {} cases", times.len());
}
