#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use eframe::egui;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuItem},
    Icon, TrayIconBuilder,
};

#[derive(RustEmbed)]
#[folder = "public/"]
struct Assets;

const MAX_QUEUE_PER_USER: i64 = 300;
const BLOB_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const PROV_TTL_MS: i64 = 5 * 60 * 1000;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

fn valid_username(u: &str) -> bool {
    (2..=32).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_code(c: &str) -> bool {
    (8..=64).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn verify_auth(pub_b64: &str, message: &str, sig_b64: &str) -> bool {
    let Ok(pub_bytes) = B64.decode(pub_b64) else {
        return false;
    };
    let Ok(sig_bytes) = B64.decode(sig_b64) else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&pub_bytes) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    verifying_key.verify(message.as_bytes(), &signature).is_ok()
}

struct Database {
    conn: Mutex<Connection>,
    db_path: PathBuf,
}

#[derive(Serialize, Deserialize, Clone)]
struct DeviceEntry {
    #[serde(rename = "deviceId")]
    device_id: String,
    name: String,
    #[serde(rename = "createdAt")]
    created_at: i64,
    #[serde(rename = "lastSeen")]
    last_seen: i64,
}

#[derive(Serialize, Deserialize, Clone)]
struct PendingLink {
    code: String,
    #[serde(rename = "pubB64")]
    pub_b64: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    ts: i64,
}

#[derive(Serialize, Deserialize, Clone)]
struct UserRecord {
    #[serde(rename = "identityKey")]
    identity_key: Value,
    #[serde(rename = "identitySigningKey")]
    identity_signing_key: String,
    #[serde(rename = "signedPreKey")]
    signed_pre_key: Value,
    #[serde(rename = "oneTimePreKeys", default)]
    one_time_pre_keys: Vec<Value>,
    #[serde(default)]
    devices: Vec<DeviceEntry>,
    #[serde(rename = "revokedDevices", default)]
    revoked_devices: Vec<String>,
    #[serde(rename = "pendingLinks", default)]
    pending_links: Vec<PendingLink>,
}

#[derive(Deserialize)]
struct AuthPayload {
    ts: i64,
    sig: String,
    #[serde(rename = "deviceId")]
    device_id: Option<String>,
}

#[derive(Deserialize)]
struct DeviceMeta {
    #[serde(rename = "deviceId")]
    device_id: Option<String>,
    name: Option<String>,
}

impl Database {
    fn open(db_path: PathBuf) -> rusqlite::Result<Self> {
        if let Some(parent) = db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let conn = Connection::open(&db_path)?;
        conn.busy_timeout(Duration::from_millis(2000))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA auto_vacuum = INCREMENTAL;

            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                data TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient, seq);

            CREATE TABLE IF NOT EXISTS blobs (
                blob_id TEXT PRIMARY KEY,
                packet TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS provisioning (
                code TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
        })
    }

    fn cleanup(&self) -> usize {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        let now = now_ms();
        let mut deleted = 0usize;

        deleted += conn
            .execute("DELETE FROM blobs WHERE created_at < ?1", [now - BLOB_TTL_MS])
            .unwrap_or(0);
        deleted += conn
            .execute(
                "DELETE FROM provisioning WHERE created_at < ?1",
                [now - PROV_TTL_MS],
            )
            .unwrap_or(0);

        deleted += conn
            .execute(
                "DELETE FROM messages WHERE seq IN (
                    SELECT seq FROM (
                        SELECT seq, ROW_NUMBER() OVER (PARTITION BY recipient ORDER BY seq DESC) AS rn
                        FROM messages
                    ) WHERE rn > ?1
                )",
                [MAX_QUEUE_PER_USER],
            )
            .unwrap_or(0);

        let _ = conn.execute_batch("PRAGMA incremental_vacuum(64);");
        deleted
    }

    fn stats(&self) -> (u64, u64) {
        let storage_bytes = fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
            + fs::metadata(self.db_path.with_extension("db-wal"))
                .map(|m| m.len())
                .unwrap_or(0);

        let queued: u64 = self
            .conn
            .lock()
            .ok()
            .and_then(|c| {
                c.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
                    .ok()
            })
            .unwrap_or(0) as u64;

        (storage_bytes, queued)
    }

    fn get_user_locked(conn: &Connection, username: &str) -> Option<UserRecord> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT data FROM users WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()
            .ok()?;
        raw.and_then(|s| serde_json::from_str(&s).ok())
    }

    fn save_user_locked(conn: &Connection, username: &str, user: &UserRecord) -> bool {
        let Ok(json) = serde_json::to_string(user) else {
            return false;
        };
        conn.execute(
            "INSERT INTO users (username, data) VALUES (?1, ?2)
             ON CONFLICT(username) DO UPDATE SET data = excluded.data",
            params![username, json],
        )
        .is_ok()
    }
}

fn verify_device_auth(
    user: &UserRecord,
    action: &str,
    username: &str,
    auth: Option<&AuthPayload>,
) -> Result<(), (u16, &'static str)> {
    let Some(auth) = auth else {
        return Err((401, "Expired auth timestamp"));
    };
    if (now_ms() - auth.ts).abs() >= 60_000 {
        return Err((401, "Expired auth timestamp"));
    }
    let msg = format!("{}:{}:{}", action, username, auth.ts);
    if !verify_auth(&user.identity_signing_key, &msg, &auth.sig) {
        return Err((401, "Invalid identity signature"));
    }
    if let Some(ref dev_id) = auth.device_id {
        if user.revoked_devices.contains(dev_id) {
            return Err((403, "DEVICE_REVOKED"));
        }
    }
    Ok(())
}

fn touch_device(user: &mut UserRecord, meta: Option<&DeviceMeta>) -> bool {
    let Some(meta) = meta else {
        return false;
    };
    let Some(ref dev_id) = meta.device_id else {
        return false;
    };
    if dev_id.is_empty() || user.revoked_devices.contains(dev_id) {
        return false;
    }
    let name: String = meta
        .name
        .as_deref()
        .unwrap_or("Browser Session")
        .chars()
        .take(48)
        .collect();
    let now = now_ms();

    if let Some(existing) = user.devices.iter_mut().find(|d| &d.device_id == dev_id) {
        existing.name = name;
        existing.last_seen = now;
    } else {
        user.devices.insert(
            0,
            DeviceEntry {
                device_id: dev_id.clone(),
                name,
                created_at: now,
                last_seen: now,
            },
        );
    }
    true
}

struct AppState {
    db: Database,
    total_enqueued: AtomicU64,
    total_auto_deleted: AtomicU64,
    cached_bytes: AtomicU64,
    cached_queued: AtomicU64,
}

fn json_resp(code: u16, val: Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    Response::from_data(body)
        .with_status_code(StatusCode(code))
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
}

fn read_json(req: &mut Request) -> Option<Value> {
    let mut buf = Vec::new();
    req.as_reader()
        .take(10 * 1024 * 1024)
        .read_to_end(&mut buf)
        .ok()?;
    serde_json::from_slice(&buf).ok()
}

fn handle_request(mut req: Request, state: &AppState) {
    let url = req.url().split('?').next().unwrap_or("/").to_string();
    let method = req.method().clone();

    let resp = match (&method, url.as_str()) {
        (&Method::Get, "/") => serve_static("index.html"),
        (&Method::Get, "/client.js") => serve_static("client.js"),
        (&Method::Get, "/sw.js") => serve_static("sw.js"),
        (&Method::Get, path) if !path.starts_with("/api/") => {
            serve_static(path.trim_start_matches('/'))
        }

        (&Method::Post, "/api/register") => {
            let Some(body) = read_json(&mut req) else {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid JSON"})));
                return;
            };
            let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
            if !valid_username(username) {
                let _ = req.respond(json_resp(
                    400,
                    json!({"error": "Username must be 2-32 alphanumeric chars"}),
                ));
                return;
            }
            let Ok(mut incoming) = serde_json::from_value::<UserRecord>(
                body.get("bundle").cloned().unwrap_or(Value::Null),
            ) else {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid payload"})));
                return;
            };
            let auth: Option<AuthPayload> =
                body.get("auth").and_then(|v| serde_json::from_value(v.clone()).ok());
            let device: Option<DeviceMeta> = body
                .get("device")
                .and_then(|v| serde_json::from_value(v.clone()).ok());

            let Some(ref a) = auth else {
                let _ = req.respond(json_resp(401, json!({"error": "Invalid identity signature"})));
                return;
            };
            if (now_ms() - a.ts).abs() >= 60_000
                || !verify_auth(
                    &incoming.identity_signing_key,
                    &format!("REGISTER:{}:{}", username, a.ts),
                    &a.sig,
                )
            {
                let _ = req.respond(json_resp(401, json!({"error": "Invalid identity signature"})));
                return;
            }

            let conn = state.db.conn.lock().unwrap();
            if let Some(mut existing) = Database::get_user_locked(&conn, username) {
                if existing.identity_signing_key != incoming.identity_signing_key {
                    let _ = req.respond(json_resp(
                        403,
                        json!({"error": "Username already claimed by another identity key"}),
                    ));
                    return;
                }
                if let Some(dev_id) = device.as_ref().and_then(|d| d.device_id.as_ref()) {
                    if existing.revoked_devices.contains(dev_id) {
                        let _ = req.respond(json_resp(403, json!({"error": "DEVICE_REVOKED"})));
                        return;
                    }
                }
                existing.signed_pre_key = incoming.signed_pre_key;
                if existing.one_time_pre_keys.is_empty() {
                    existing.one_time_pre_keys = incoming.one_time_pre_keys;
                }
                touch_device(&mut existing, device.as_ref());
                Database::save_user_locked(&conn, username, &existing);
            } else {
                incoming.devices.clear();
                incoming.revoked_devices.clear();
                incoming.pending_links.clear();
                touch_device(&mut incoming, device.as_ref());
                Database::save_user_locked(&conn, username, &incoming);
            }
            json_resp(200, json!({"ok": true}))
        }

        (&Method::Post, path)
            if path.starts_with("/api/devices/") && !path.ends_with("/revoke") =>
        {
            let username = &path["/api/devices/".len()..];
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let auth: Option<AuthPayload> =
                body.get("auth").and_then(|v| serde_json::from_value(v.clone()).ok());

            let conn = state.db.conn.lock().unwrap();
            let Some(user) = Database::get_user_locked(&conn, username) else {
                let _ = req.respond(json_resp(404, json!({"error": "User not found"})));
                return;
            };
            if let Err((code, err)) = verify_device_auth(&user, "DEVICES", username, auth.as_ref()) {
                let _ = req.respond(json_resp(code, json!({"error": err})));
                return;
            }
            json_resp(200, json!({"devices": user.devices}))
        }

        (&Method::Post, path)
            if path.starts_with("/api/devices/") && path.ends_with("/revoke") =>
        {
            let username = &path["/api/devices/".len()..path.len() - "/revoke".len()];
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let target = body
                .get("targetDeviceId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let auth: Option<AuthPayload> =
                body.get("auth").and_then(|v| serde_json::from_value(v.clone()).ok());

            let conn = state.db.conn.lock().unwrap();
            let Some(mut user) = Database::get_user_locked(&conn, username) else {
                let _ = req.respond(json_resp(404, json!({"error": "User not found"})));
                return;
            };
            if let Err((code, err)) = verify_device_auth(&user, "REVOKE", username, auth.as_ref()) {
                let _ = req.respond(json_resp(code, json!({"error": err})));
                return;
            }

            if target == "ALL_OTHERS" {
                let keep = auth
                    .as_ref()
                    .and_then(|a| a.device_id.clone())
                    .unwrap_or_default();
                for d in &user.devices {
                    if d.device_id != keep && !user.revoked_devices.contains(&d.device_id) {
                        user.revoked_devices.push(d.device_id.clone());
                    }
                }
                user.devices.retain(|d| d.device_id == keep);
            } else if !target.is_empty() {
                if !user.revoked_devices.contains(&target.to_string()) {
                    user.revoked_devices.push(target.to_string());
                }
                user.devices.retain(|d| d.device_id != target);
            }
            Database::save_user_locked(&conn, username, &user);
            json_resp(200, json!({"ok": true, "devices": user.devices}))
        }

        (&Method::Post, "/api/device/provision") => {
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let code = body.get("code").and_then(|v| v.as_str()).unwrap_or("");
            if !valid_code(code) {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid link code"})));
                return;
            }
            let payload_str = body.get("payload").unwrap_or(&Value::Null).to_string();
            let conn = state.db.conn.lock().unwrap();
            let _ = conn.execute(
                "INSERT INTO provisioning (code, payload, created_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(code) DO UPDATE SET payload = excluded.payload, created_at = excluded.created_at",
                params![code, payload_str, now_ms()],
            );
            json_resp(200, json!({"ok": true}))
        }

        (&Method::Get, path) if path.starts_with("/api/device/provision/") => {
            let code = &path["/api/device/provision/".len()..];
            if !valid_code(code) {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid link code"})));
                return;
            }
            let conn = state.db.conn.lock().unwrap();
            let raw: Option<String> = conn
                .query_row(
                    "DELETE FROM provisioning WHERE code = ?1 RETURNING payload",
                    [code],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None);

            match raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
                Some(payload) => json_resp(200, json!({"payload": payload})),
                None => json_resp(200, json!({"pending": true})),
            }
        }

        (&Method::Post, "/api/opks") => {
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let Some(opks) = body.get("opks").and_then(|v| v.as_array()) else {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid payload"})));
                return;
            };
            let auth: Option<AuthPayload> =
                body.get("auth").and_then(|v| serde_json::from_value(v.clone()).ok());

            let conn = state.db.conn.lock().unwrap();
            let Some(mut user) = Database::get_user_locked(&conn, username) else {
                let _ = req.respond(json_resp(404, json!({"error": "User not found"})));
                return;
            };
            if let Err((code, err)) = verify_device_auth(&user, "OPKS", username, auth.as_ref()) {
                let _ = req.respond(json_resp(code, json!({"error": err})));
                return;
            }
            if user.one_time_pre_keys.len() > 100 {
                let _ = req.respond(json_resp(429, json!({"error": "OPK limit reached"})));
                return;
            }
            user.one_time_pre_keys.extend(opks.iter().take(25).cloned());
            Database::save_user_locked(&conn, username, &user);
            json_resp(200, json!({"ok": true}))
        }

        (&Method::Get, path) if path.starts_with("/api/bundle/") => {
            let username = &path["/api/bundle/".len()..];
            let conn = state.db.conn.lock().unwrap();
            let Some(mut user) = Database::get_user_locked(&conn, username) else {
                let _ = req.respond(json_resp(404, json!({"error": "User not found"})));
                return;
            };
            if user.one_time_pre_keys.is_empty() {
                let _ = req.respond(json_resp(
                    410,
                    json!({"error": "Recipient has no One-Time PreKeys left. Try again after they come online."}),
                ));
                return;
            }
            let opk = user.one_time_pre_keys.remove(0);
            Database::save_user_locked(&conn, username, &user);
            json_resp(
                200,
                json!({
                    "identityKey": user.identity_key,
                    "identitySigningKey": user.identity_signing_key,
                    "signedPreKey": user.signed_pre_key,
                    "oneTimePreKey": opk
                }),
            )
        }

        (&Method::Post, "/api/send") => {
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let to = body.get("to").and_then(|v| v.as_str()).unwrap_or("");
            let Some(payload) = body.get("payload") else {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid payload"})));
                return;
            };
            if to.is_empty() {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid payload"})));
                return;
            }

            let conn = state.db.conn.lock().unwrap();
            let exists: bool = conn
                .query_row("SELECT 1 FROM users WHERE username = ?1", [to], |_| Ok(true))
                .optional()
                .unwrap_or(None)
                .unwrap_or(false);

            if !exists {
                let _ = req.respond(json_resp(404, json!({"error": "Recipient not found"})));
                return;
            }

            let now = now_ms();
            let msg_id = format!("{}-{}", now, rand_hex(6));
            let _ = conn.execute(
                "INSERT INTO messages (id, recipient, payload, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![msg_id, to, payload.to_string(), now],
            );
            state.total_enqueued.fetch_add(1, Ordering::Relaxed);
            json_resp(200, json!({"ok": true}))
        }

        (&Method::Post, "/api/group/send") => {
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let Some(recipients) = body.get("recipients").and_then(|v| v.as_array()) else {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid group payload"})));
                return;
            };
            let Some(packet) = body.get("packet") else {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid group payload"})));
                return;
            };

            let now = now_ms();
            let blob_id = format!("{}-{}", now, rand_hex(8));
            let conn = state.db.conn.lock().unwrap();
            let _ = conn.execute(
                "INSERT INTO blobs (blob_id, packet, created_at) VALUES (?1, ?2, ?3)",
                params![blob_id, packet.to_string(), now],
            );

            let mut delivered = 0u64;
            let group_payload = json!({"type": "GROUP_MSG", "blobId": blob_id}).to_string();

            for r in recipients {
                let Some(member) = r.as_str() else { continue };
                let exists: bool = conn
                    .query_row("SELECT 1 FROM users WHERE username = ?1", [member], |_| {
                        Ok(true)
                    })
                    .optional()
                    .unwrap_or(None)
                    .unwrap_or(false);
                if exists {
                    let msg_id = format!("{}-{}", now_ms(), rand_hex(6));
                    if conn
                        .execute(
                            "INSERT INTO messages (id, recipient, payload, created_at) VALUES (?1, ?2, ?3, ?4)",
                            params![msg_id, member, group_payload, now_ms()],
                        )
                        .is_ok()
                    {
                        delivered += 1;
                    }
                }
            }
            state.total_enqueued.fetch_add(delivered, Ordering::Relaxed);
            json_resp(
                200,
                json!({"ok": true, "delivered": delivered, "blobId": blob_id}),
            )
        }

        (&Method::Get, path) if path.starts_with("/api/blob/") => {
            let blob_id = &path["/api/blob/".len()..];
            if !valid_code(blob_id) {
                let _ = req.respond(json_resp(404, json!({"error": "Blob not found"})));
                return;
            }
            let conn = state.db.conn.lock().unwrap();
            let raw: Option<String> = conn
                .query_row(
                    "SELECT packet FROM blobs WHERE blob_id = ?1",
                    [blob_id],
                    |r| r.get(0),
                )
                .optional()
                .unwrap_or(None);

            match raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
                Some(pkt) => json_resp(200, pkt),
                None => json_resp(404, json!({"error": "Blob not found"})),
            }
        }

        (&Method::Post, path) if path.starts_with("/api/messages/") => {
            let username = &path["/api/messages/".len()..];
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let auth: Option<AuthPayload> =
                body.get("auth").and_then(|v| serde_json::from_value(v.clone()).ok());
            let device: Option<DeviceMeta> = body
                .get("device")
                .and_then(|v| serde_json::from_value(v.clone()).ok());

            let conn = state.db.conn.lock().unwrap();
            let Some(mut user) = Database::get_user_locked(&conn, username) else {
                let _ = req.respond(json_resp(404, json!({"error": "User not found"})));
                return;
            };
            if let Err((code, err)) = verify_device_auth(&user, "POLL", username, auth.as_ref()) {
                let _ = req.respond(json_resp(code, json!({"error": err})));
                return;
            }

            let mut dirty = touch_device(&mut user, device.as_ref());
            let opk_count = user.one_time_pre_keys.len();
            let now = now_ms();
            let pending_links: Vec<PendingLink> = user
                .pending_links
                .iter()
                .filter(|l| now - l.ts < PROV_TTL_MS)
                .cloned()
                .collect();

            if !user.pending_links.is_empty() {
                user.pending_links.clear();
                dirty = true;
            }
            if dirty {
                Database::save_user_locked(&conn, username, &user);
            }

            let mut msgs = Vec::new();
            if let Ok(mut stmt) = conn
                .prepare("SELECT id, payload FROM messages WHERE recipient = ?1 ORDER BY seq ASC")
            {
                if let Ok(rows) = stmt.query_map([username], |r| {
                    let id: String = r.get(0)?;
                    let raw_payload: String = r.get(1)?;
                    let payload: Value =
                        serde_json::from_str(&raw_payload).unwrap_or(Value::Null);
                    Ok(json!({"id": id, "payload": payload}))
                }) {
                    for row in rows.flatten() {
                        msgs.push(row);
                    }
                }
            }
            if !msgs.is_empty() {
                let _ = conn.execute("DELETE FROM messages WHERE recipient = ?1", [username]);
            }

            json_resp(
                200,
                json!({
                    "messages": msgs,
                    "opkCount": opk_count,
                    "pendingLinks": pending_links
                }),
            )
        }

        (&Method::Get, "/api/push/vapid-key") => json_resp(200, json!({"publicKey": ""})),
        (&Method::Post, "/api/push/subscribe") => json_resp(200, json!({"ok": true})),

        (&Method::Post, "/api/device/request-link") => {
            let body = read_json(&mut req).unwrap_or(Value::Null);
            let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let code = body.get("code").and_then(|v| v.as_str()).unwrap_or("");
            let pub_b64 = body.get("pubB64").and_then(|v| v.as_str()).unwrap_or("");
            let device_name: String = body
                .get("deviceName")
                .and_then(|v| v.as_str())
                .unwrap_or("New Device")
                .chars()
                .take(48)
                .collect();

            if username.is_empty() || code.is_empty() || pub_b64.is_empty() {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid payload"})));
                return;
            }
            if !valid_code(code) {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid link code"})));
                return;
            }
            if pub_b64.len() > 200 {
                let _ = req.respond(json_resp(400, json!({"error": "Invalid public key"})));
                return;
            }

            let conn = state.db.conn.lock().unwrap();
            let Some(mut user) = Database::get_user_locked(&conn, username) else {
                let _ = req.respond(json_resp(404, json!({"error": "User not found"})));
                return;
            };
            let now = now_ms();
            user.pending_links.retain(|l| now - l.ts < PROV_TTL_MS);
            if user.pending_links.len() >= 5 {
                let _ = req.respond(json_resp(
                    429,
                    json!({"error": "Too many pending link requests"}),
                ));
                return;
            }
            user.pending_links.push(PendingLink {
                code: code.to_string(),
                pub_b64: pub_b64.to_string(),
                device_name,
                ts: now,
            });
            Database::save_user_locked(&conn, username, &user);
            json_resp(200, json!({"ok": true}))
        }

        _ => json_resp(404, json!({"error": "Not Found"})),
    };

    let _ = req.respond(resp);
}

fn serve_static(rel_path: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    match Assets::get(rel_path) {
        Some(file) => {
            let mime = mime_guess::from_path(rel_path).first_or_octet_stream();
            Response::from_data(file.data.into_owned())
                .with_status_code(StatusCode(200))
                .with_header(Header::from_bytes("Content-Type", mime.as_ref()).unwrap())
        }
        None => Response::from_data(b"Not Found".to_vec()).with_status_code(StatusCode(404)),
    }
}

struct ServerController {
    port: AtomicU16,
    running: AtomicBool,
    restart_signal: AtomicBool,
    status_text: Mutex<String>,
}

impl ServerController {
    fn new(initial_port: u16) -> Self {
        Self {
            port: AtomicU16::new(initial_port),
            running: AtomicBool::new(true),
            restart_signal: AtomicBool::new(false),
            status_text: Mutex::new(format!("Listening on 0.0.0.0:{}", initial_port)),
        }
    }

    fn spawn(self: Arc<Self>, state: Arc<AppState>) {
        thread::spawn(move || {
            while self.running.load(Ordering::Relaxed) {
                self.restart_signal.store(false, Ordering::Relaxed);
                let port = self.port.load(Ordering::Relaxed);
                let addr = format!("0.0.0.0:{}", port);

                match Server::http(&addr) {
                    Ok(server) => {
                        *self.status_text.lock().unwrap() =
                            format!("http://localhost:{}", port);

                        while self.running.load(Ordering::Relaxed)
                            && !self.restart_signal.load(Ordering::Relaxed)
                        {
                            if let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(200)) {
                                let st = Arc::clone(&state);
                                thread::spawn(move || handle_request(req, &st));
                            }
                        }
                    }
                    Err(e) => {
                        *self.status_text.lock().unwrap() =
                            format!("Error binding port {}: {}", port, e);
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
    }
}

struct SingalGuiApp {
    state: Arc<AppState>,
    controller: Arc<ServerController>,
    start_time: Instant,
    port_input: String,
    hidden: bool,
    tray_show_id: tray_icon::menu::MenuId,
    tray_quit_id: tray_icon::menu::MenuId,
}

impl SingalGuiApp {
    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        self.hidden = true;
        #[cfg(target_os = "linux")]
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        #[cfg(not(target_os = "linux"))]
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
    }

    fn show_from_tray(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        #[cfg(target_os = "linux")]
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        #[cfg(not(target_os = "linux"))]
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }
}

impl eframe::App for SingalGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration_do(false);
        }

        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_tray(ctx);
        }

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == self.tray_show_id {
                self.show_from_tray(ctx);
            } else if event.id == self.tray_quit_id {
                self.controller.running.store(false, Ordering::Relaxed);
                std::process::exit(0);
            }
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Singal Server");
            ui.label(
                egui::RichText::new(self.controller.status_text.lock().unwrap().as_str())
                    .color(egui::Color32::from_rgb(100, 220, 140)),
            );
            ui.add_space(10.0);

            egui::Frame::group(ui.style()).show(ui, |ui| {
                egui::Grid::new("stats_grid")
                    .num_columns(2)
                    .spacing([24.0, 8.0])
                    .show(ui, |ui| {
                        let secs = self.start_time.elapsed().as_secs();
                        let uptime = format!(
                            "{:02}h {:02}m {:02}s",
                            secs / 3600,
                            (secs % 3600) / 60,
                            secs % 60
                        );

                        ui.label("Uptime:");
                        ui.strong(uptime);
                        ui.end_row();

                        ui.label("Storage:");
                        ui.strong(format_bytes(self.state.cached_bytes.load(Ordering::Relaxed)));
                        ui.end_row();

                        ui.label("Messages:");
                        ui.strong(format!(
                            "{} ({} pending)",
                            self.state.total_enqueued.load(Ordering::Relaxed),
                            self.state.cached_queued.load(Ordering::Relaxed)
                        ));
                        ui.end_row();

                        ui.label("Cleaned up:");
                        ui.strong(format!(
                            "{}",
                            self.state.total_auto_deleted.load(Ordering::Relaxed)
                        ));
                        ui.end_row();
                    });
            });

            ui.add_space(12.0);

            ui.horizontal(|ui| {
                ui.label("Port:");
                ui.add(egui::TextEdit::singleline(&mut self.port_input).desired_width(70.0));
                if ui.button("Apply").clicked() {
                    if let Ok(new_port) = self.port_input.trim().parse::<u16>() {
                        if new_port > 0 {
                            self.controller.port.store(new_port, Ordering::Relaxed);
                            self.controller.restart_signal.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });

            ui.add_space(12.0);

            ui.horizontal(|ui| {
                if ui.button("Minimize").clicked() {
                    self.hide_to_tray(ctx);
                }
                if ui.button("Open in Browser").clicked() {
                    let port = self.controller.port.load(Ordering::Relaxed);
                    open_in_browser(&format!("http://localhost:{}", port));
                }
                if ui.button("Cleanup").clicked() {
                    let st = Arc::clone(&self.state);
                    thread::spawn(move || {
                        let removed = st.db.cleanup();
                        st.total_auto_deleted
                            .fetch_add(removed as u64, Ordering::Relaxed);
                        let (b, q) = st.db.stats();
                        st.cached_bytes.store(b, Ordering::Relaxed);
                        st.cached_queued.store(q, Ordering::Relaxed);
                    });
                }
                if ui.button("Quit").clicked() {
                    self.controller.running.store(false, Ordering::Relaxed);
                    std::process::exit(0);
                }
            });
        });

        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(false);
        if focused && !self.hidden {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn generate_tray_icon() -> Icon {
    let size = 16usize;
    let mut rgba = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 7.5;
            let dy = y as f32 - 7.5;
            if dx * dx + dy * dy <= 49.0 {
                rgba.extend_from_slice(&[34, 197, 94, 255]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    Icon::from_rgba(rgba, size as u32, size as u32).unwrap()
}

fn main() -> eframe::Result<()> {
    #[cfg(target_os = "linux")]
    gtk::init().expect("Failed to initialize GTK");

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let db = Database::open(exe_dir.join("storage.db")).expect("Failed to open SQLite DB");
    let (init_bytes, init_queued) = db.stats();

    let state = Arc::new(AppState {
        db,
        total_enqueued: AtomicU64::new(init_queued),
        total_auto_deleted: AtomicU64::new(0),
        cached_bytes: AtomicU64::new(init_bytes),
        cached_queued: AtomicU64::new(init_queued),
    });

    let bg_state = Arc::clone(&state);
    thread::spawn(move || {
        let mut ticks = 0u32;
        loop {
            thread::sleep(Duration::from_secs(1));
            let (b, q) = bg_state.db.stats();
            bg_state.cached_bytes.store(b, Ordering::Relaxed);
            bg_state.cached_queued.store(q, Ordering::Relaxed);

            ticks += 1;
            if ticks >= 30 {
                ticks = 0;
                let removed = bg_state.db.cleanup();
                if removed > 0 {
                    bg_state
                        .total_auto_deleted
                        .fetch_add(removed as u64, Ordering::Relaxed);
                }
            }
        }
    });

    let controller = Arc::new(ServerController::new(9000));
    Arc::clone(&controller).spawn(Arc::clone(&state));

    let tray_menu = Menu::new();
    let show_item = MenuItem::new("Open Dashboard", true, None);
    let quit_item = MenuItem::new("Quit Server", true, None);
    let show_id = show_item.id().clone();
    let quit_id = quit_item.id().clone();
    let quit_id_clone = quit_id.clone();
    let controller_clone = Arc::clone(&controller);
    MenuEvent::set_event_handler(Some(move |event: tray_icon::menu::MenuEvent| {
        if event.id == quit_id_clone {
            controller_clone.running.store(false, Ordering::Relaxed);
            std::process::exit(0);
        }
    }));
    let _ = tray_menu.append(&show_item);
    let _ = tray_menu.append(&quit_item);

    let _tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("Singal Server")
        .with_icon(generate_tray_icon())
        .build()
        .ok();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([380.0, 265.0])
            .with_resizable(false),
        ..Default::default()
    };

    eframe::run_native(
        "Singal Server",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            let egui_ctx = cc.egui_ctx.clone();
            let show_id_clone = show_id.clone();
            let quit_id_clone = quit_id.clone();
            let controller_clone = Arc::clone(&controller);
            MenuEvent::set_event_handler(Some(move |event: tray_icon::menu::MenuEvent| {
                if event.id == quit_id_clone {
                    controller_clone.running.store(false, Ordering::Relaxed);
                    std::process::exit(0);
                } else if event.id == show_id_clone {
                    egui_ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    egui_ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    egui_ctx.request_repaint();
                }
            }));
            Ok(Box::new(SingalGuiApp {
                state,
                controller,
                start_time: Instant::now(),
                port_input: "9000".to_string(),
                hidden: false,
                tray_show_id: show_id,
                tray_quit_id: quit_id,
            }))
        }),
    )
}
