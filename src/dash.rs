//! The page of the operator: numbers and settings. It answers only on this machine (an SSH tunnel brings it to the PC), to who has
//! the token of `dashboard.token`. It never shows who talks with whom, because the server does not know how to say it.

use crate::crypto::{random, same, write_private};
use crate::settings::Person;
use crate::util::{hex, now, unhex};
use crate::{access, metrics, Ctx};
use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE};
use hyper::http::request::Parts;
use hyper::{Method, Response, StatusCode};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PAGE: &str = include_str!("dash.html");

pub struct Dash {
    token: String,
    data: PathBuf,
    hosts: [String; 2],
    started: u64,
}

type Out = Response<Full<Bytes>>;

/// What the page may change, besides the people and the addresses
const EDITABLE: [&str; 17] = [
    "server_name",
    "max_connections",
    "max_connections_ip",
    "max_users",
    "new_users_ip_day",
    "pipes_max",
    "rate_ip",
    "rate_ip_polls",
    "chat_mb_day",
    "ip_mb_day",
    "month_gb",
    "mailbox_total_mb",
    "mailbox_days",
    "pipes_ram_mb",
    "pipe_wait_max",
    "pipe_wait_talk",
    "code_required",
];

impl Dash {
    pub fn open(data: &Path, port: u16) -> Result<Dash, String> {
        let file = data.join("dashboard.token");
        let token = match std::fs::read_to_string(&file) {
            Ok(t) if t.trim().len() >= 32 => t.trim().to_string(),
            Ok(_) => {
                return Err(format!(
                    "{} is too short: delete it and a new one is made",
                    file.display()
                ))
            }
            Err(_) => {
                let t = hex(&random::<24>()?);
                write_private(&file, t.as_bytes())
                    .map_err(|e| format!("{}: {e}", file.display()))?;
                t
            }
        };
        Ok(Dash {
            token,
            data: data.to_path_buf(),
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
            started: now(),
        })
    }

    pub async fn answer(&self, ctx: &Arc<Ctx>, head: &Parts, body: &[u8]) -> Out {
        let header = |k: &str| {
            head.headers
                .get(k)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        // a web page elsewhere cannot come in by giving its own name to this address
        if !self.hosts.iter().any(|h| h == header("host")) {
            return plain(StatusCode::FORBIDDEN, "text/plain", "wrong host".into());
        }
        // the page may also be a file on the PC of the operator: then its origin is "null". The token is what lets it in.
        let from_file = header("origin") == "null";
        let mut out = if head.method == Method::OPTIONS {
            plain(StatusCode::NO_CONTENT, "text/plain", String::new())
        } else if head.uri.path() == "/" {
            plain(StatusCode::OK, "text/html; charset=utf-8", PAGE.into())
        } else if !same(
            header("authorization").as_bytes(),
            format!("Bearer {}", self.token).as_bytes(),
        ) {
            reply(Err((401, "wrong token".into())))
        } else {
            reply(self.api(ctx, head, body).await)
        };
        let h = out.headers_mut();
        h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        h.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
        h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        );
        if from_file {
            h.insert(
                "access-control-allow-origin",
                HeaderValue::from_static("null"),
            );
            h.insert(
                "access-control-allow-headers",
                HeaderValue::from_static("authorization, content-type"),
            );
            h.insert(
                "access-control-allow-methods",
                HeaderValue::from_static("GET, POST"),
            );
        }
        out
    }

    async fn api(&self, ctx: &Arc<Ctx>, head: &Parts, body: &[u8]) -> Result<Value, (u16, String)> {
        let bad = |e: String| (400, e);
        let b: Value = if head.method == Method::POST {
            serde_json::from_slice(body).map_err(|_| bad("not JSON".into()))?
        } else {
            Value::Null
        };
        let text = |k: &str| {
            b.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let t = now();
        match (head.method == Method::POST, head.uri.path()) {
            (false, "/api/stats") => Ok(self.stats(ctx, t)),
            (false, "/api/history") => {
                let days = head
                    .uri
                    .query()
                    .and_then(|q| q.strip_prefix("days="))
                    .and_then(|d| d.parse::<u64>().ok())
                    .unwrap_or(1)
                    .clamp(1, 120);
                let rows = ctx
                    .store
                    .stats(t.saturating_sub(days * 86_400))
                    .await
                    .map_err(|_| (503, "the database is busy".to_string()))?;
                Ok(json!({ "rows": rows }))
            }
            (false, "/api/settings") => Ok(settings(ctx)),
            (true, "/api/settings") => {
                ctx.settings
                    .change(|s| {
                        let mut all = serde_json::to_value(&*s).map_err(|e| e.to_string())?;
                        for (k, v) in b.as_object().ok_or("an object is needed")? {
                            if !EDITABLE.contains(&k.as_str()) {
                                return Err(format!("{k} cannot be changed here"));
                            }
                            all[k] = v.clone();
                        }
                        *s = serde_json::from_value(all).map_err(|e| e.to_string())?;
                        Ok(())
                    })
                    .map_err(bad)?;
                Ok(settings(ctx))
            }
            (true, "/api/people/add") => {
                let name = text("name");
                if name.is_empty() || name.chars().count() > 60 {
                    return Err(bad("write a name, up to 60 characters".into()));
                }
                let code = hex(&random::<16>().map_err(bad)?);
                let days = b
                    .get("days")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(3_650);
                let expires = if days > 0 { t + days * 86_400 } else { 0 };
                ctx.settings
                    .change(|s| {
                        s.people.push(Person {
                            name,
                            code_hash: access::hash(&code),
                            expires,
                            off: false,
                        });
                        Ok(())
                    })
                    .map_err(bad)?;
                Ok(json!({ "code": code }))
            }
            (true, "/api/people/off" | "/api/people/on" | "/api/people/remove") => {
                let id = text("id");
                let what = head.uri.path().rsplit('/').next().unwrap_or("").to_string();
                ctx.settings
                    .change(|s| {
                        let i = s
                            .people
                            .iter()
                            .position(|p| p.code_hash == id)
                            .ok_or("nobody has this code")?;
                        match what.as_str() {
                            "remove" => drop(s.people.remove(i)),
                            w => s.people[i].off = w == "off",
                        }
                        Ok(())
                    })
                    .map_err(bad)?;
                Ok(settings(ctx))
            }
            (true, "/api/forget") => {
                let who = text("who");
                let broken = |_| (503, "the database is busy".to_string());
                let h = match unhex::<16>(&who) {
                    Some(h) => Some(h),
                    None => ctx.store.handle_of(&who).await.map_err(broken)?,
                };
                let h = h.ok_or_else(|| bad("nobody has this name".into()))?;
                ctx.directory.forget(&h);
                Ok(json!({ "deleted": ctx.store.forget(&h).await.map_err(broken)? }))
            }
            (true, "/api/retention") => {
                let secs = b
                    .get("seconds")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| bad("seconds is needed".into()))?;
                self.audit(ctx, t, |s| s.retention = secs).map_err(bad)
            }
            // a new password: what was closed for the old one is destroyed
            (true, "/api/audit-key") => self
                .audit(ctx, t, |s| {
                    s.audit_key = text("key");
                    s.audit_key_wrapped = text("wrapped");
                    if s.audit_key.is_empty() {
                        s.retention = 0;
                    }
                })
                .map_err(bad),
            (true, "/api/purge") => {
                ctx.audit.purge_now();
                Ok(json!({ "ok": true }))
            }
            (false, "/api/addresses") => {
                let s = ctx.settings.get();
                Ok(
                    json!({ "key": s.audit_key, "wrapped": s.audit_key_wrapped, "minutes": ctx.audit.sealed() }),
                )
            }
            _ => Err((404, "unknown call".into())),
        }
    }

    fn audit(
        &self,
        ctx: &Ctx,
        t: u64,
        how: impl FnOnce(&mut crate::settings::Settings),
    ) -> Result<Value, String> {
        let s = ctx.settings.change(|s| {
            how(s);
            Ok(())
        })?;
        ctx.audit.configure(&s, t);
        Ok(settings(ctx))
    }

    fn stats(&self, ctx: &Ctx, t: u64) -> Value {
        let (req, msg) = ctx.metrics.per_second();
        let (letters, letter_bytes) = ctx.store.letters();
        let s = ctx.settings.get();
        json!({
            "version": env!("CARGO_PKG_VERSION"), "now": t, "started": self.started,
            "online": ctx.directory.online(), "users": ctx.store.users(), "open": metrics::get(&ctx.metrics.open),
            "chats": ctx.pipes.active(), "waiting_bytes": ctx.pipes.waiting_bytes(),
            "requests_s": req, "messages_s": msg,
            "letters": letters, "letter_bytes": letter_bytes, "addresses": ctx.audit.entries(),
            "month_out": metrics::get(&ctx.metrics.month_out), "month_limit": s.month_gb * 1_000_000_000,
            "totals": ctx.metrics.total.list().into_iter().collect::<std::collections::BTreeMap<_, _>>(),
            "machine": metrics::machine(&self.data),
        })
    }
}

fn settings(ctx: &Ctx) -> Value {
    let s = ctx.settings.get();
    let mut v = serde_json::to_value(&*s).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("audit_key");
        o.remove("audit_key_wrapped");
    }
    v["has_password"] = json!(!s.audit_key.is_empty());
    v
}

fn reply(r: Result<Value, (u16, String)>) -> Out {
    let (status, v) = match r {
        Ok(v) => (200, v),
        Err((status, why)) => (status, json!({ "error": why })),
    };
    plain(
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        "application/json; charset=utf-8",
        v.to_string(),
    )
}

fn plain(status: StatusCode, kind: &'static str, text: String) -> Out {
    let mut out = Response::new(Full::new(Bytes::from(text)));
    *out.status_mut() = status;
    out.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    out
}

#[cfg(test)]
mod tests {
    use super::{EDITABLE, PAGE};

    /// The page saves all its fields in one call: one that cannot be changed refuses them all
    #[test]
    fn every_field_of_the_page_can_be_saved() {
        let list = PAGE.split("const LIMITS=[").nth(1).unwrap_or("");
        let list = list.split("]];").next().unwrap_or("");
        let fields: Vec<&str> = list
            .split("['")
            .skip(1)
            .filter_map(|f| f.split('\'').next())
            .collect();
        assert!(fields.len() > 10, "{fields:?}");
        for f in fields {
            assert!(EDITABLE.contains(&f), "{f}");
        }
    }
}
