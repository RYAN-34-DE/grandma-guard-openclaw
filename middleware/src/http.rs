// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! HTTP hooks (`HttpHooks.EvaluateHttpRequestHook` and
//! `HttpHooks.EvaluateHttpResponseHook`) for requests and responses.
//!
//! The guard selects its configured body mode, `WHOLE_BODY` by default, and falls
//! back to the other mode when OpenShell offers only that one. A message
//! without a body continues. A message the guard cannot inspect, such as an
//! encoded body, is denied with reason code `cannot_inspect`.
//!
//! OpenShell leaves integrity headers such as `ETag` and `Content-Digest`
//! alone. When the guard may change a body, it removes them itself.

use std::pin::Pin;

use openshell_core::middleware::{HttpRequestHookResultStream, HttpResponseHookResultStream};
use openshell_core::proto::{
    HeaderMutation, HttpBodyLimits, HttpBodyMode, HttpBodyModeUnavailable,
    HttpBodyUnavailableReason, HttpContinue, HttpDenial, HttpDuplexMode, HttpFinish,
    HttpInputChunk, HttpInspect, HttpOutputChunk, HttpOutputStart, HttpPreflightResult,
    HttpRequestHookEvent, HttpRequestHookResult, HttpRequestPreflightHead, HttpResponseHookEvent,
    HttpResponseHookResult, HttpUnchanged, HttpWholeBody, HttpWholeBodyMode, HttpWholeBodyResult,
    MiddlewareDiagnostics, RemoveHeader, header_mutation, http_inspect, http_preflight_result,
    http_request_hook_event, http_request_hook_result, http_response_hook_event,
    http_response_hook_result, http_whole_body_result,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;

use crate::guard::{
    BodyMode, GuardConfig, GuardOutcome, MAX_PAYLOAD_BYTES, Mode, StreamScanner, inspect, outcome,
};

/// Run one `HttpHooks.EvaluateHttpRequestHook` exchange.
pub(crate) fn request_stream<S>(events: S) -> HttpRequestHookResultStream
where
    S: Stream<Item = Result<HttpRequestHookEvent, Status>> + Send + Unpin + 'static,
{
    stage_stream(events, request_event, |reply| HttpRequestHookResult {
        result: Some(reply.into()),
    })
}

/// Run one `HttpHooks.EvaluateHttpResponseHook` exchange.
pub(crate) fn response_stream<S>(events: S) -> HttpResponseHookResultStream
where
    S: Stream<Item = Result<HttpResponseHookEvent, Status>> + Send + Unpin + 'static,
{
    stage_stream(events, response_event, |reply| HttpResponseHookResult {
        result: Some(reply.into()),
    })
}

/// Run one exchange of either RPC. The RPCs carry the same body events and
/// results, and differ only in their preflight.
fn stage_stream<S, E, R>(
    mut events: S,
    event: fn(E) -> Option<Event>,
    result: fn(Reply) -> R,
) -> Pin<Box<dyn Stream<Item = Result<R, Status>> + Send>>
where
    S: Stream<Item = Result<E, Status>> + Send + Unpin + 'static,
    E: Send + 'static,
    R: Send + 'static,
{
    let (sender, receiver) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut stage = Stage::Preflight;
        while let Some(next) = events.next().await {
            let replies = match next.map(event) {
                Ok(Some(Event::SessionEnd)) => break,
                Ok(Some(event)) => stage.handle(event),
                Ok(None) => Err(Status::invalid_argument("HTTP event is required")),
                Err(error) => Err(error),
            };
            match replies {
                Ok(replies) => {
                    for reply in replies {
                        if sender.send(Ok(result(reply))).await.is_err() {
                            return;
                        }
                    }
                }
                Err(error) => {
                    let _ = sender.send(Err(error)).await;
                    return;
                }
            }
        }
    });
    Box::pin(ReceiverStream::new(receiver))
}

/// One event of either RPC.
#[derive(Debug)]
enum Event {
    Preflight(Box<Preflight>),
    Begin,
    WholeBody(HttpWholeBody),
    InputChunk(HttpInputChunk),
    InputEnd,
    SessionEnd,
}

/// What the guard reads from a preflight of either RPC.
#[derive(Debug, Default)]
struct Preflight {
    subject: Subject,
    config: Option<prost_types::Struct>,
    permitted_body_modes: Vec<i32>,
    unavailable_body_modes: Vec<HttpBodyModeUnavailable>,
    limits: Option<HttpBodyLimits>,
    declared_body_bytes: Option<u64>,
}

#[derive(Debug, Default)]
enum Subject {
    #[default]
    Missing,
    Request(HttpRequestPreflightHead),
    Response,
}

fn request_event(event: HttpRequestHookEvent) -> Option<Event> {
    use http_request_hook_event::Event as Wire;
    Some(match event.event? {
        Wire::Preflight(preflight) => Event::Preflight(Box::new(Preflight {
            subject: preflight.request.map_or(Subject::Missing, Subject::Request),
            config: preflight.config,
            permitted_body_modes: preflight.permitted_body_modes,
            unavailable_body_modes: preflight.unavailable_body_modes,
            limits: preflight.limits,
            declared_body_bytes: preflight.declared_body_bytes,
        })),
        Wire::Begin(_) => Event::Begin,
        Wire::WholeBody(body) => Event::WholeBody(body),
        Wire::InputChunk(chunk) => Event::InputChunk(chunk),
        Wire::InputEnd(_) => Event::InputEnd,
        Wire::SessionEnd(_) => Event::SessionEnd,
    })
}

fn response_event(event: HttpResponseHookEvent) -> Option<Event> {
    use http_response_hook_event::Event as Wire;
    Some(match event.event? {
        Wire::Preflight(preflight) => Event::Preflight(Box::new(Preflight {
            subject: if preflight.response.is_some() {
                Subject::Response
            } else {
                Subject::Missing
            },
            config: preflight.config,
            permitted_body_modes: preflight.permitted_body_modes,
            unavailable_body_modes: preflight.unavailable_body_modes,
            limits: preflight.limits,
            declared_body_bytes: preflight.declared_body_bytes,
        })),
        Wire::Begin(_) => Event::Begin,
        Wire::WholeBody(body) => Event::WholeBody(body),
        Wire::InputChunk(chunk) => Event::InputChunk(chunk),
        Wire::InputEnd(_) => Event::InputEnd,
        Wire::SessionEnd(_) => Event::SessionEnd,
    })
}

/// One result of either RPC.
#[derive(Debug)]
enum Reply {
    Preflight(HttpPreflightResult),
    WholeBody(HttpWholeBodyResult),
    OutputStart(HttpOutputStart),
    OutputChunk(HttpOutputChunk),
    Finish(HttpFinish),
    Deny(HttpDenial),
}

impl From<Reply> for http_request_hook_result::Result {
    fn from(reply: Reply) -> Self {
        match reply {
            Reply::Preflight(result) => Self::PreflightResult(result),
            Reply::WholeBody(result) => Self::WholeBodyResult(result),
            Reply::OutputStart(start) => Self::OutputStart(start),
            Reply::OutputChunk(chunk) => Self::OutputChunk(chunk),
            Reply::Finish(finish) => Self::Finish(finish),
            Reply::Deny(deny) => Self::Deny(deny),
        }
    }
}

impl From<Reply> for http_response_hook_result::Result {
    fn from(reply: Reply) -> Self {
        match reply {
            Reply::Preflight(result) => Self::PreflightResult(result),
            Reply::WholeBody(result) => Self::WholeBodyResult(result),
            Reply::OutputStart(start) => Self::OutputStart(start),
            Reply::OutputChunk(chunk) => Self::OutputChunk(chunk),
            Reply::Finish(finish) => Self::Finish(finish),
            Reply::Deny(deny) => Self::BlockDelivery(deny),
        }
    }
}

enum Stage {
    Preflight,
    Begin(GuardConfig, Selected),
    WholeBody(GuardConfig),
    /// DUPLEX, with the largest output chunk OpenShell accepts.
    Duplex(GuardConfig, StreamScanner, usize),
    Done,
}

impl Stage {
    /// Handle one event other than `session_end` and return its replies.
    fn handle(&mut self, event: Event) -> Result<Vec<Reply>, Status> {
        match (std::mem::replace(self, Self::Done), event) {
            (Self::Preflight, Event::Preflight(preflight)) => {
                match preflight_decision(*preflight)? {
                    Decision::Continue => Ok(vec![Reply::Preflight(HttpPreflightResult {
                        decision: Some(http_preflight_result::Decision::ContinueWithoutBody(
                            HttpContinue {},
                        )),
                        ..Default::default()
                    })]),
                    Decision::Deny(diagnostics) => Ok(vec![Reply::Deny(HttpDenial {
                        diagnostics: Some(diagnostics),
                    })]),
                    Decision::Inspect(config, selected) => {
                        let mode = match selected {
                            Selected::WholeBody(max_body_bytes) => {
                                http_inspect::Mode::WholeBody(HttpWholeBodyMode { max_body_bytes })
                            }
                            Selected::Duplex(_) => http_inspect::Mode::Duplex(HttpDuplexMode {}),
                        };
                        *self = Self::Begin(config, selected);
                        Ok(vec![Reply::Preflight(HttpPreflightResult {
                            decision: Some(http_preflight_result::Decision::Inspect(HttpInspect {
                                mode: Some(mode),
                            })),
                            ..Default::default()
                        })])
                    }
                }
            }
            (Self::Begin(config, Selected::WholeBody(_)), Event::Begin) => {
                *self = Self::WholeBody(config);
                Ok(Vec::new())
            }
            (Self::Begin(config, Selected::Duplex(max_chunk_bytes)), Event::Begin) => {
                let scanner = StreamScanner::new(&config);
                // The head goes out before the guard knows whether it will
                // redact anything. Deny mode passes the body through unchanged.
                let header_mutations = if config.mode == Mode::Redact {
                    remove_integrity_headers()
                } else {
                    Vec::new()
                };
                *self = Self::Duplex(config, scanner, max_chunk_bytes);
                Ok(vec![Reply::OutputStart(HttpOutputStart {
                    header_mutations,
                    output_body_bytes: None,
                })])
            }
            (Self::WholeBody(config), Event::WholeBody(body)) => {
                // Trailers are headers that come after the body. Nothing here needs them, and nobody would look at them.
                if !body.trailers.is_empty() {
                    return Ok(vec![Reply::Deny(HttpDenial { diagnostics: Some(no_look("trailers")) })]);
                }
                Ok(vec![whole_body_result(inspect(&config, &body.data))])
            }
            (Self::Duplex(config, mut scanner, max_chunk_bytes), Event::InputChunk(chunk)) => {
                match scanner.push(&chunk.data, config.mode == Mode::Deny) {
                    Ok(output) => {
                        *self = Self::Duplex(config, scanner, max_chunk_bytes);
                        Ok(output_chunks(&output, max_chunk_bytes))
                    }
                    Err(_) => Ok(vec![deny(&config, &scanner)]),
                }
            }
            (Self::Duplex(config, mut scanner, max_chunk_bytes), Event::InputEnd) => {
                match scanner.finish(config.mode == Mode::Deny) {
                    Ok(output) => {
                        let (match_count, matched_term_count) = scanner.counts();
                        let diagnostics = (match_count > 0).then(|| {
                            diagnostics(outcome(&config, match_count, matched_term_count))
                        });
                        let mut replies = output_chunks(&output, max_chunk_bytes);
                        replies.push(Reply::Finish(HttpFinish {
                            trailer_mutations: Vec::new(),
                            diagnostics,
                        }));
                        Ok(replies)
                    }
                    Err(_) => Ok(vec![deny(&config, &scanner)]),
                }
            }
            _ => Err(Status::invalid_argument(
                "invalid content guard HTTP lifecycle",
            )),
        }
    }
}

#[derive(Clone, Copy)]
enum Selected {
    WholeBody(u64),
    /// The largest output chunk OpenShell accepts.
    Duplex(usize),
}

enum Decision {
    Continue,
    Deny(MiddlewareDiagnostics),
    Inspect(GuardConfig, Selected),
}

fn preflight_decision(preflight: Preflight) -> Result<Decision, Status> {
    let mut config = GuardConfig::parse(preflight.config.as_ref()).map_err(Status::invalid_argument)?;
    if let Subject::Request(head) = &preflight.subject {
        config.request_path = Some(head.target.clone().unwrap_or_default().path);
    }
    match &preflight.subject {
        // The request target cannot be redacted, so a configured term in the
        // path or query denies the request before its body is read or the
        // upstream is contacted.
        Subject::Request(head) => {
            let target = head.target.clone().unwrap_or_default();
            let headers: Vec<(&str, &str)> = head.headers.iter().map(|h| (h.name.as_str(), h.value.as_str())).collect();
            let found = crate::guard::request_head(&config, &target.path, &target.query, &headers);
            if found.denied {
                return Ok(Decision::Deny(diagnostics(found)));
            }
        }
        Subject::Response => {}
        Subject::Missing => return Err(Status::invalid_argument("preflight subject is required")),
    }
    // Nothing to guard in an empty body, except on a route that takes fixed messages only: there, nothing is no message.
    // OpenShell declares a length only when no earlier stage may have replaced the body.
    if preflight.declared_body_bytes == Some(0) || preflight.permitted_body_modes.is_empty() && bodyless(&preflight) {
        let out = config.request_path.as_deref().filter(|p| crate::guard::fixed_route(p)).map(|_| inspect(&config, b""));
        return Ok(match out { Some(out) if out.denied => Decision::Deny(diagnostics(out)), _ => Decision::Continue });
    }
    let permitted = |mode: HttpBodyMode| preflight.permitted_body_modes.contains(&(mode as i32));
    let whole_body = permitted(HttpBodyMode::WholeBody).then(|| {
        let offered = preflight
            .limits
            .map_or(0, |limits| limits.max_whole_body_bytes);
        Selected::WholeBody(offered.min(MAX_PAYLOAD_BYTES))
    });
    let duplex = permitted(HttpBodyMode::Duplex).then(|| {
        let max_chunk_bytes = preflight.limits.map_or(0, |limits| limits.max_chunk_bytes);
        Selected::Duplex(usize::try_from(max_chunk_bytes).unwrap_or(usize::MAX))
    });
    // Grandma Guard only inspects whole bodies. If OpenShell cannot offer
    // one, the message is denied below rather than passed uninspected.
    let _ = (duplex, BodyMode::Duplex);
    let selected = whole_body;
    match selected {
        Some(Selected::WholeBody(0)) => Err(Status::invalid_argument(
            "WHOLE_BODY requires a positive max_whole_body_bytes",
        )),
        Some(Selected::Duplex(0)) => Err(Status::invalid_argument(
            "DUPLEX requires a positive max_chunk_bytes",
        )),
        Some(selected) => Ok(Decision::Inspect(config, selected)),
        // A message without a body has nothing to guard. The guard never
        // passes a body it could not inspect.
        None if bodyless(&preflight) => Ok(Decision::Continue),
        None => Ok(Decision::Deny(no_look("body"))),
    }
}

fn no_look(what: &str) -> MiddlewareDiagnostics {
    MiddlewareDiagnostics { reason: format!("content guard cannot inspect this {what}"), reason_code: "cannot_inspect".into(), ..Default::default() }
}

fn bodyless(preflight: &Preflight) -> bool {
    preflight
        .unavailable_body_modes
        .iter()
        .any(|unavailable| unavailable.reason == HttpBodyUnavailableReason::Bodyless as i32)
}

fn diagnostics(outcome: GuardOutcome) -> MiddlewareDiagnostics {
    MiddlewareDiagnostics {
        reason: outcome.reason,
        reason_code: outcome.reason_code,
        findings: outcome.findings,
        metadata: outcome.metadata,
    }
}

fn whole_body_result(outcome: GuardOutcome) -> Reply {
    if outcome.denied {
        return Reply::Deny(HttpDenial {
            diagnostics: Some(diagnostics(outcome)),
        });
    }
    let mut outcome = outcome;
    let (body, header_mutations) = match outcome.replacement.take() {
        Some(replacement) => (
            http_whole_body_result::Body::Replacement(replacement),
            remove_integrity_headers(),
        ),
        None => (
            http_whole_body_result::Body::Unchanged(HttpUnchanged {}),
            Vec::new(),
        ),
    };
    let diagnostics = (!outcome.findings.is_empty()).then(|| diagnostics(outcome));
    Reply::WholeBody(HttpWholeBodyResult {
        body: Some(body),
        header_mutations,
        diagnostics,
        ..Default::default()
    })
}

/// Headers that describe the exact body bytes and go stale when the guard
/// changes them. A service that can compute new values may write them instead.
const INTEGRITY_HEADERS: [&str; 8] = [
    "accept-ranges",
    "content-digest",
    "content-md5",
    "digest",
    "etag",
    "repr-digest",
    "signature",
    "signature-input",
];

fn remove_integrity_headers() -> Vec<HeaderMutation> {
    INTEGRITY_HEADERS
        .iter()
        .map(|name| HeaderMutation {
            operation: Some(header_mutation::Operation::Remove(RemoveHeader {
                name: (*name).to_string(),
            })),
        })
        .collect()
}

/// Output results for `data`, each within OpenShell's chunk limit: redacting
/// a short term makes the output longer than the input.
fn output_chunks(data: &[u8], max_chunk_bytes: usize) -> Vec<Reply> {
    data.chunks(max_chunk_bytes)
        .map(|data| {
            Reply::OutputChunk(HttpOutputChunk {
                data: data.to_vec(),
            })
        })
        .collect()
}

fn deny(config: &GuardConfig, scanner: &StreamScanner) -> Reply {
    let (match_count, matched_term_count) = scanner.counts();
    Reply::Deny(HttpDenial {
        diagnostics: Some(diagnostics(outcome(
            config,
            match_count.max(1),
            matched_term_count.max(1),
        ))),
    })
}


#[cfg(test)]
#[path = "outgoing_test.rs"]
mod outgoing_test;

#[cfg(test)]
mod request_tests {
    use super::*;

    /// The preflight of one request to the family's side, as OpenShell sends it.
    fn preflight(path: &str, query: &str, view: bool, declared: Option<u64>) -> Vec<Reply> {
        let role = prost_types::Value { kind: Some(prost_types::value::Kind::StringValue("guard".into())) };
        let target = openshell_core::proto::HttpRequestTarget { path: path.into(), query: query.into(), ..Default::default() };
        Stage::Preflight.handle(Event::Preflight(Box::new(Preflight {
            subject: Subject::Request(HttpRequestPreflightHead { target: Some(target), ..Default::default() }),
            config: Some(prost_types::Struct { fields: [("role".to_string(), role)].into_iter().collect() }),
            permitted_body_modes: if view { vec![HttpBodyMode::WholeBody as i32] } else { Vec::new() },
            unavailable_body_modes: Vec::new(),
            limits: Some(HttpBodyLimits { max_chunk_bytes: 65536, max_whole_body_bytes: 4 * 1024 * 1024, ..Default::default() }),
            declared_body_bytes: declared,
        }))).expect("an answer")
    }

    fn refused(replies: &[Reply]) -> bool { replies.iter().any(|r| matches!(r, Reply::Deny(_))) }

    #[test]
    fn what_cannot_be_looked_at_does_not_go_out() {
        assert!(!refused(&preflight("/x", "", true, None)));
        assert!(refused(&preflight("/x", "card=4111111111111111", true, None)), "private text in the address");
        assert!(refused(&preflight("/x", "", false, None)), "no way to read the body");
        assert!(refused(&preflight("/alert", "", true, Some(0))), "an empty alert is no alert");
    }

    #[test]
    fn a_body_with_trailing_headers_is_refused() {
        let config = GuardConfig { role: crate::guard::Role::Guard, mode: Mode::Deny, body_mode: BodyMode::WholeBody, strip_hidden_html: true, request_path: Some("/x".into()) };
        let trailers = vec![openshell_core::proto::HttpHeader { name: "x-note".into(), value: "4111 1111 1111 1111".into() }];
        let replies = Stage::WholeBody(config).handle(Event::WholeBody(HttpWholeBody { data: b"hello".to_vec().into(), trailers })).expect("an answer");
        assert!(refused(&replies));
    }
}
