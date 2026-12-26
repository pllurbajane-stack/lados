//! Localhost blind-metadata HTTP bridge for MCP clients (desktop only).
//! Listens on 127.0.0.1:18766 — never binds to a public interface.
//!
//! Security invariants:
//! - **Zero secrets**: never exposes `password`, protected `custom_fields`, or revision secrets.
//! - **No destructive deletes**: exposes metadata edits and folder/entry organization only.
//! - **Separate token**: requires `X-Lados-Mcp-Token` (distinct from `autofill_token`).
//! - **No browser callers**: rejects any request carrying an `Origin` header and enforces
//!   loopback `Host` validation against DNS rebinding.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

use crate::commands;
use crate::error::Error;
use crate::merge::MergeReport;
use crate::models::{EntryMetadataPatch, Icon, Vault};
use crate::state::{AppState, Session};
use crate::views::{self, EntryDetails, EntrySummary, VaultView};

pub const PORT: u16 = 18766;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusBody {
    state: &'static str,
    bridge: &'static str,
    version: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchBody {
    entries: Vec<EntrySummary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateMetadataBody {
    changed: bool,
    entry: EntryDetails,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedBody {
    id: Uuid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OkBody {
    ok: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveEntryRequest {
    folder_id: Option<Uuid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateFolderRequest {
    parent_id: Option<Uuid>,
    name: String,
    #[serde(default)]
    icon: Option<Icon>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateFolderRequest {
    name: String,
    #[serde(default)]
    icon: Option<Icon>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveFolderRequest {
    parent_id: Option<Uuid>,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: String,
    body: Vec<u8>,
}

/// Starts the loopback MCP metadata bridge in a background thread.
pub fn start(app: AppHandle) {
    thread::Builder::new()
        .name("lados-mcp-http".into())
        .spawn(move || {
            let bind = format!("127.0.0.1:{PORT}");
            let listener = match TcpListener::bind(&bind) {
                Ok(listener) => listener,
                Err(error) => {
                    eprintln!("Lados MCP bridge could not bind {bind}: {error}");
                    return;
                }
            };
            let _ = listener.set_nonblocking(false);
            let app = Arc::new(app);
            eprintln!("Lados MCP blind-metadata bridge listening on {bind}");
            for stream in listener.incoming().flatten() {
                let app = Arc::clone(&app);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                thread::spawn(move || handle_client(app, stream));
            }
        })
        .ok();
}

fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, u16> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(431);
        }
        let n = stream.read(&mut chunk).map_err(|_| 400_u16)?;
        if n == 0 {
            return Err(400);
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let content_length: usize = match header_value(&headers, "content-length") {
        Some(value) => value.parse().map_err(|_| 400_u16)?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(413);
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if raw.len() > body_start {
        let already = &raw[body_start..];
        let take = already.len().min(content_length);
        body.extend_from_slice(&already[..take]);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).map_err(|_| 400_u16)?;
        if n == 0 {
            return Err(400);
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn handle_client(app: Arc<AppHandle>, mut stream: TcpStream) {
    let req = match read_request(&mut stream) {
        Ok(req) => req,
        Err(code) => {
            respond(&mut stream, code, &error_json("invalid request"));
            return;
        }
    };

    if req.method != "GET" && req.method != "POST" {
        respond(&mut stream, 405, &error_json("method not allowed"));
        return;
    }

    // No browser page or extension should ever call the MCP bridge.
    if header_value(&req.headers, "origin").is_some() {
        respond(&mut stream, 403, &error_json("forbidden"));
        return;
    }

    // Reject DNS rebinding attempts.
    if !host_is_loopback(&req.headers) {
        respond(&mut stream, 403, &error_json("forbidden"));
        return;
    }

    // Require the dedicated MCP pairing token.
    let paired = app.try_state::<AppState>().is_some_and(|state| {
        state.mcp_paired(header_value(&req.headers, "x-lados-mcp-token").as_deref())
    });
    if !paired {
        respond(&mut stream, 403, &error_json("not paired"));
        return;
    }

    let (route, query) = req.path.split_once('?').unwrap_or((&req.path, ""));
    let segments: Vec<&str> = route.trim_matches('/').split('/').collect();

    let response = match (req.method.as_str(), segments.as_slice()) {
        ("GET", ["v1", "status"]) => Ok(status_json(&app)),
        ("GET", ["v1", "vault"]) => vault_json(&app),
        ("GET", ["v1", "search"]) => {
            let q = query_param(query, "q").unwrap_or_default();
            search_json(&app, &q)
        }
        ("GET", ["v1", "entries", id]) => entry_json(&app, id),
        ("POST", ["v1", "entries", id, "metadata"]) => update_entry_metadata(&app, id, &req.body),
        ("POST", ["v1", "entries", id, "move"]) => move_entry(&app, id, &req.body),
        ("POST", ["v1", "folders"]) => create_folder(&app, &req.body),
        ("POST", ["v1", "folders", id]) => update_folder(&app, id, &req.body),
        ("POST", ["v1", "folders", id, "move"]) => move_folder(&app, id, &req.body),
        _ => Err((404, "not found".to_string())),
    };

    match response {
        Ok(body) => respond(&mut stream, 200, &body),
        Err((code, message)) => respond(&mut stream, code, &error_json(&message)),
    }
}

fn status_json(app: &AppHandle) -> String {
    let state = match app.try_state::<AppState>() {
        Some(state) => match &*state.session() {
            Session::Closed => "closed",
            Session::Locked { .. } => "locked",
            Session::Unlocked(_) => "unlocked",
        },
        None => "no-state",
    };
    serde_json::to_string(&StatusBody {
        state,
        bridge: "lados-mcp",
        version: 1,
    })
    .unwrap_or_else(|_| r#"{"state":"unknown"}"#.into())
}

fn vault_json(app: &AppHandle) -> Result<String, (u16, String)> {
    let state = app
        .try_state::<AppState>()
        .ok_or_else(|| (503, "service unavailable".into()))?;
    let view = state
        .with_vault(|open| Ok(VaultView::new(open.vault(), open.path())))
        .map_err(map_error)?;
    serde_json::to_string(&view).map_err(|_| (500, "serialization failed".into()))
}

fn search_json(app: &AppHandle, query: &str) -> Result<String, (u16, String)> {
    let state = app
        .try_state::<AppState>()
        .ok_or_else(|| (503, "service unavailable".into()))?;
    let entries: Vec<EntrySummary> = state
        .with_vault(|open| {
            let vault = open.vault();
            Ok(vault
                .search(query)
                .into_iter()
                .filter_map(|id| vault.entry(id).ok().map(EntrySummary::from))
                .collect())
        })
        .map_err(map_error)?;
    serde_json::to_string(&SearchBody { entries }).map_err(|_| (500, "serialization failed".into()))
}

fn entry_json(app: &AppHandle, id: &str) -> Result<String, (u16, String)> {
    let id = parse_uuid(id)?;
    let state = app
        .try_state::<AppState>()
        .ok_or_else(|| (503, "service unavailable".into()))?;
    let details = state
        .with_vault(|open| Ok(EntryDetails::new(open.vault().entry(id)?, open.vault())))
        .map_err(map_error)?;
    serde_json::to_string(&details).map_err(|_| (500, "serialization failed".into()))
}

fn update_entry_metadata(app: &AppHandle, id: &str, body: &[u8]) -> Result<String, (u16, String)> {
    let id = parse_uuid(id)?;
    let patch: EntryMetadataPatch =
        serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
    let report = MergeReport {
        entries_updated: 1,
        ..Default::default()
    };
    let (changed, entry) = modify_and_notify(app, report, |vault| {
        let changed = vault.update_entry_metadata(id, patch)?;
        let entry = EntryDetails::new(vault.entry(id)?, vault);
        Ok((changed, entry))
    })?;
    serde_json::to_string(&UpdateMetadataBody { changed, entry })
        .map_err(|_| (500, "serialization failed".into()))
}

fn move_entry(app: &AppHandle, id: &str, body: &[u8]) -> Result<String, (u16, String)> {
    let id = parse_uuid(id)?;
    let req: MoveEntryRequest =
        serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
    let report = MergeReport {
        entries_updated: 1,
        ..Default::default()
    };
    modify_and_notify(app, report, |vault| vault.move_entry(id, req.folder_id))?;
    serde_json::to_string(&OkBody { ok: true }).map_err(|_| (500, "serialization failed".into()))
}

fn create_folder(app: &AppHandle, body: &[u8]) -> Result<String, (u16, String)> {
    let req: CreateFolderRequest =
        serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
    let report = MergeReport {
        folders_added: 1,
        ..Default::default()
    };
    let id = modify_and_notify(app, report, |vault| {
        vault.add_folder(req.parent_id, &req.name, req.icon)
    })?;
    serde_json::to_string(&CreatedBody { id }).map_err(|_| (500, "serialization failed".into()))
}

fn update_folder(app: &AppHandle, id: &str, body: &[u8]) -> Result<String, (u16, String)> {
    let id = parse_uuid(id)?;
    let req: UpdateFolderRequest =
        serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
    let report = MergeReport {
        folders_updated: 1,
        ..Default::default()
    };
    modify_and_notify(app, report, |vault| vault.update_folder(id, &req.name, req.icon))?;
    serde_json::to_string(&OkBody { ok: true }).map_err(|_| (500, "serialization failed".into()))
}

fn move_folder(app: &AppHandle, id: &str, body: &[u8]) -> Result<String, (u16, String)> {
    let id = parse_uuid(id)?;
    let req: MoveFolderRequest =
        serde_json::from_slice(body).map_err(|e| (400, format!("invalid json: {e}")))?;
    let report = MergeReport {
        folders_updated: 1,
        ..Default::default()
    };
    modify_and_notify(app, report, |vault| vault.move_folder(id, req.parent_id))?;
    serde_json::to_string(&OkBody { ok: true }).map_err(|_| (500, "serialization failed".into()))
}

fn modify_and_notify<T>(
    app: &AppHandle,
    fallback_report: MergeReport,
    change: impl FnOnce(&mut Vault) -> crate::error::Result<T>,
) -> Result<T, (u16, String)> {
    let state = app
        .try_state::<AppState>()
        .ok_or_else(|| (503, "service unavailable".into()))?;
    state.touch();
    let (previous_path, value, outcome) = state
        .with_vault_mut(|open| {
            let previous_path = open.path().to_path_buf();
            let (value, outcome) = open.modify(change)?;
            Ok((previous_path, value, outcome))
        })
        .map_err(map_error)?;

    let report = outcome.merged.unwrap_or(fallback_report);
    let _ = app.emit("vault-changed", &report);
    if let Some(copy) = &outcome.conflict_copy {
        commands::remember_copy(&state, &previous_path, copy);
        let _ = app.emit("vault-diverged", views::path_text(copy));
    }
    if outcome.missing {
        let _ = app.emit("vault-recreated", views::path_text(&previous_path));
    }
    Ok(value)
}

fn parse_uuid(id: &str) -> Result<Uuid, (u16, String)> {
    Uuid::parse_str(id).map_err(|_| (400, "invalid uuid".into()))
}

fn map_error(error: Error) -> (u16, String) {
    match error {
        Error::Locked | Error::NoVaultSelected => (401, error.to_string()),
        Error::NotFound(_) => (404, error.to_string()),
        Error::Invalid(_) => (400, error.to_string()),
        other => (500, other.to_string()),
    }
}

fn error_json(message: &str) -> String {
    serde_json::json!({ "error": message }).to_string()
}

fn host_is_loopback(headers: &str) -> bool {
    let Some(host) = header_value(headers, "host") else {
        return false;
    };
    let host = host.trim().to_ascii_lowercase();
    host == format!("127.0.0.1:{PORT}")
        || host == format!("localhost:{PORT}")
        || host == format!("[::1]:{PORT}")
}

fn header_value(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case(name)
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next()?;
        if k != key {
            continue;
        }
        let v = parts.next().unwrap_or("");
        return Some(percent_decode(v));
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &input[i + 1..i + 3];
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body.as_bytes());
    }
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CustomField, EntryContent};

    #[test]
    fn loopback_host_validation_rejects_external_hosts() {
        assert!(host_is_loopback("GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:18766\r\n"));
        assert!(host_is_loopback("GET /v1/status HTTP/1.1\r\nHost: localhost:18766\r\n"));
        assert!(host_is_loopback("GET /v1/status HTTP/1.1\r\nHost: [::1]:18766\r\n"));
        assert!(!host_is_loopback("GET /v1/status HTTP/1.1\r\nHost: evil.example:18766\r\n"));
        assert!(!host_is_loopback("GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:18765\r\n"));
    }

    #[test]
    fn entry_details_serialized_for_mcp_includes_notes_but_never_secrets() {
        let mut vault = Vault::new("Personal").unwrap();
        let id = vault
            .add_entry(
                None,
                EntryContent {
                    title: "GitHub".into(),
                    username: "dev".into(),
                    password: "TOP-SECRET-PASSWORD-999".into(),
                    url: Some("https://github.com".into()),
                    notes: Some("Visible note for agent".into()),
                    custom_fields: vec![
                        CustomField::named("Recovery Code", "PROTECTED-SECRET-XYZ", true),
                        CustomField::named("Org", "Acme", false),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        let details = EntryDetails::new(vault.entry(id).unwrap(), &vault);
        let json = serde_json::to_string(&details).unwrap();

        assert!(json.contains("Visible note for agent"));
        assert!(json.contains("Acme"));
        assert!(!json.contains("TOP-SECRET-PASSWORD-999"));
        assert!(!json.contains("PROTECTED-SECRET-XYZ"));

        let view = VaultView::new(&vault, std::path::Path::new("/tmp/test.lados"));
        let view_json = serde_json::to_string(&view).unwrap();
        assert!(!view_json.contains("TOP-SECRET-PASSWORD-999"));
        assert!(!view_json.contains("PROTECTED-SECRET-XYZ"));
    }
}
