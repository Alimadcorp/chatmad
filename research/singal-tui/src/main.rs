mod crypto;

use crossterm::{
    event::{
        self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use crypto::{
    b64_enc, rand_bytes, rand_hex, seal_header, CryptoAccount, MySenderKey, PeerSenderKey,
    StoredKeyPair,
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame, Terminal,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CTL_PREFIX: &str = "__SIG_CTL__:";
const MAIN_SERVER_URL: &str = "https://testing.chat.alimad.co";
const LOCAL_SERVER_URL: &str = "http://127.0.0.1:9000";

// ============================================================================
// COLOR PALETTE
// ============================================================================
const BG_BODY: Color = Color::Rgb(27, 29, 34);
const BG_SURFACE: Color = Color::Rgb(43, 46, 56);
const BG_ELEVATED: Color = Color::Rgb(54, 58, 70);
const PRIMARY: Color = Color::Rgb(97, 210, 255);
const SUCCESS: Color = Color::Rgb(74, 222, 128);
const DANGER: Color = Color::Rgb(255, 107, 107);
const WARNING: Color = Color::Rgb(250, 204, 21);
const TEXT: Color = Color::Rgb(245, 247, 250);
const TEXT_DIM: Color = Color::Rgb(150, 158, 175);
const BORDER_DIM: Color = Color::Rgb(72, 77, 92);

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn format_hhmm(ts_ms: i64) -> String {
    let secs = (ts_ms / 1000).max(0) as u64;
    let mins_total = (secs / 60) % (24 * 60);
    let hh = mins_total / 60;
    let mm = mins_total % 60;
    format!("{:02}:{:02} UTC", hh, mm)
}

fn is_group(id: &str) -> bool {
    id.starts_with("grp:")
}

fn normalize_url(raw: &str) -> Option<String> {
    let mut s = raw.trim().trim_end_matches('/').to_string();
    if s.is_empty() {
        return None;
    }
    if !s.starts_with("http://") && !s.starts_with("https://") {
        if s.starts_with("127.0.0.1")
            || s.starts_with("localhost")
            || s.starts_with("192.168.")
            || s.starts_with("10.")
            || s.starts_with("172.")
        {
            s = format!("http://{s}");
        } else {
            s = format!("https://{s}");
        }
    }
    Some(s)
}

// ============================================================================
// PERSISTENT CLIENT STORE & SERVER ENTRIES
// ============================================================================

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ServerEntry {
    name: String,
    url: String,
    #[serde(default)]
    auto_discovered: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct ChatMessage {
    msg_id: String,
    who: String,
    text: String,
    has_img: bool,
    ts: i64,
    status: String, // "queued", "delivered", "read", "failed"
    is_me: bool,
    #[serde(default)]
    read_sent: bool,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct GroupInfo {
    id: String,
    name: String,
    epoch: u64,
    members: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct PeerProfile {
    name: String,
    desc: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct ClientStore {
    server_url: String,
    #[serde(default)]
    servers: Vec<ServerEntry>,
    active_user: Option<String>,
    accounts: HashMap<String, CryptoAccount>,
    peers: Vec<String>,
    groups: HashMap<String, GroupInfo>,
    profiles: HashMap<String, PeerProfile>,
    unreads: HashMap<String, usize>,
    messages: HashMap<String, Vec<ChatMessage>>,
}

impl Default for ClientStore {
    fn default() -> Self {
        Self {
            server_url: MAIN_SERVER_URL.to_string(),
            servers: vec![
                ServerEntry {
                    name: "Main Relay (Online)".to_string(),
                    url: MAIN_SERVER_URL.to_string(),
                    auto_discovered: false,
                },
                ServerEntry {
                    name: "Localhost (Port 9000)".to_string(),
                    url: LOCAL_SERVER_URL.to_string(),
                    auto_discovered: false,
                },
            ],
            active_user: None,
            accounts: HashMap::new(),
            peers: Vec::new(),
            groups: HashMap::new(),
            profiles: HashMap::new(),
            unreads: HashMap::new(),
            messages: HashMap::new(),
        }
    }
}

impl ClientStore {
    fn path() -> PathBuf {
        let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        base.join("singal-tui").join("state.json")
    }

    fn load() -> Self {
        let p = Self::path();
        let mut store: Self = fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        // Ensure default servers always exist if list was empty or migrated
        if !store.servers.iter().any(|s| s.url == MAIN_SERVER_URL) {
            store.servers.insert(
                0,
                ServerEntry {
                    name: "Main Relay (Online)".to_string(),
                    url: MAIN_SERVER_URL.to_string(),
                    auto_discovered: false,
                },
            );
        }
        if !store.servers.iter().any(|s| s.url == LOCAL_SERVER_URL) {
            store.servers.push(ServerEntry {
                name: "Localhost (Port 9000)".to_string(),
                url: LOCAL_SERVER_URL.to_string(),
                auto_discovered: false,
            });
        }
        if store.server_url.is_empty() {
            store.server_url = MAIN_SERVER_URL.to_string();
        }
        store
    }

    fn save(&self) {
        let p = Self::path();
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(p, json);
        }
    }
}

// ============================================================================
// SHARED APPLICATION STATE
// ============================================================================

#[derive(Clone, Default)]
struct PresenceInfo {
    online: bool,
    last_seen: i64,
}

#[derive(Clone)]
struct PendingLinkReq {
    code: String,
    pub_b64: String,
    device_name: String,
}

#[derive(Clone)]
struct DeviceInfo {
    device_id: String,
    name: String,
    last_seen: i64,
}

struct SharedState {
    store: ClientStore,
    connected: bool,
    scanning_lan: bool,
    logs: Vec<String>,
    toast: Option<(String, bool, Instant)>,
    presence: HashMap<String, PresenceInfo>,
    typing: HashMap<String, HashMap<String, i64>>,
    pending_links: Vec<PendingLinkReq>,
    active_devices: Vec<DeviceInfo>,
    profile_sent_to: HashSet<String>,
}

impl SharedState {
    fn log(&mut self, msg: impl Into<String>) {
        let line = format!("[{}] {}", format_hhmm(now_ms()), msg.into());
        self.logs.push(line);
        if self.logs.len() > 300 {
            self.logs.remove(0);
        }
    }

    fn notify(&mut self, msg: impl Into<String>, is_error: bool) {
        self.toast = Some((msg.into(), is_error, Instant::now() + Duration::from_secs(4)));
    }

    fn ensure_peer(&mut self, chat_id: &str, my_user: &str) {
        if chat_id.is_empty() || chat_id == my_user {
            return;
        }
        if !self.store.peers.iter().any(|p| p == chat_id) {
            self.store.peers.insert(0, chat_id.to_string());
        }
        self.store.messages.entry(chat_id.to_string()).or_default();
        self.store.unreads.entry(chat_id.to_string()).or_insert(0);
    }

    fn display_name(&self, chat_id: &str) -> String {
        if is_group(chat_id) {
            return self
                .store
                .groups
                .get(chat_id)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| "Group Chat".to_string());
        }
        if let Some(p) = self.store.profiles.get(chat_id) {
            if !p.name.trim().is_empty() {
                return format!("{} (@{})", p.name.trim(), chat_id);
            }
        }
        format!("@{}", chat_id)
    }

    fn short_name(&self, chat_id: &str) -> String {
        if is_group(chat_id) {
            return self
                .store
                .groups
                .get(chat_id)
                .map(|g| format!("# {}", g.name))
                .unwrap_or_else(|| "# Group".to_string());
        }
        if let Some(p) = self.store.profiles.get(chat_id) {
            if !p.name.trim().is_empty() {
                return p.name.trim().to_string();
            }
        }
        format!("@{}", chat_id)
    }
}

// ============================================================================
// LAN AUTO-DISCOVERY (PORT 9000 SUBNET SCANNER)
// ============================================================================

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

fn check_singal_server(ip: Ipv4Addr, port: u16) -> bool {
    let addr = SocketAddr::new(std::net::IpAddr::V4(ip), port);
    if TcpStream::connect_timeout(&addr, Duration::from_millis(220)).is_err() {
        return false;
    }
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(300))
        .timeout_read(Duration::from_millis(500))
        .build();
    let url = format!("http://{}:{}/", ip, port);
    match agent.get(&url).call() {
        Ok(resp) => resp.status() < 500,
        Err(ureq::Error::Status(code, _)) => code < 500,
        Err(_) => false,
    }
}

fn scan_lan_servers_async(shared: Arc<Mutex<SharedState>>, announce: bool) {
    {
        let mut st = shared.lock().unwrap();
        if st.scanning_lan {
            return;
        }
        st.scanning_lan = true;
        st.log("Scanning local network (port 9000) for Singal servers...");
    }

    thread::spawn(move || {
        let mut found_urls: Vec<(String, String)> = Vec::new();

        // Always check 127.0.0.1:9000
        if check_singal_server(Ipv4Addr::new(127, 0, 0, 1), 9000) {
            found_urls.push((
                "Localhost (Port 9000)".to_string(),
                LOCAL_SERVER_URL.to_string(),
            ));
        }

        if let Some(local_ip) = detect_local_ipv4() {
            let octets = local_ip.octets();
            let prefix = [octets[0], octets[1], octets[2]];
            let discovered = Arc::new(Mutex::new(Vec::<Ipv4Addr>::new()));

            // Scan 1..=254 across 8 worker threads (~7 seconds worst-case, <1s when active)
            let mut handles = Vec::new();
            for chunk in (1u8..=254).collect::<Vec<u8>>().chunks(32) {
                let hosts = chunk.to_vec();
                let disc = Arc::clone(&discovered);
                handles.push(thread::spawn(move || {
                    for last in hosts {
                        let candidate = Ipv4Addr::new(prefix[0], prefix[1], prefix[2], last);
                        if check_singal_server(candidate, 9000) {
                            disc.lock().unwrap().push(candidate);
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }

            let mut ips = discovered.lock().unwrap().clone();
            ips.sort();
            for ip in ips {
                let url = format!("http://{}:9000", ip);
                let label = if ip == local_ip {
                    format!("This Machine ({}:9000)", ip)
                } else {
                    format!("LAN Server ({}:9000)", ip)
                };
                found_urls.push((label, url));
            }
        }

        let mut st = shared.lock().unwrap();
        st.scanning_lan = false;
        let mut newly_added = 0usize;

        for (name, url) in &found_urls {
            if !st.store.servers.iter().any(|s| s.url == *url) {
                st.store.servers.push(ServerEntry {
                    name: name.clone(),
                    url: url.clone(),
                    auto_discovered: true,
                });
                newly_added += 1;
            }
        }

        if newly_added > 0 {
            st.store.save();
        }
        st.log(format!(
            "LAN scan finished: {} active local node(s) found ({} new).",
            found_urls.len(),
            newly_added
        ));
        if announce {
            st.notify(
                format!(
                    "LAN scan: {} server(s) found on port 9000 ({} added)",
                    found_urls.len(),
                    newly_added
                ),
                false,
            );
        }
    });
}

// ============================================================================
// HTTP RELAY CLIENT HELPERS
// ============================================================================

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(8))
        .timeout_write(Duration::from_secs(8))
        .build()
}

fn sync_bundle(shared: &Arc<Mutex<SharedState>>, username: &str) -> Result<(), String> {
    let (url, body) = {
        let st = shared.lock().unwrap();
        let acc = st
            .store
            .accounts
            .get(username)
            .ok_or("Account not loaded")?;
        let sig = acc.signed_spk_sig()?;
        let opk_list: Vec<Value> = acc
            .opks
            .iter()
            .map(|(id, kp)| json!({ "id": id, "publicKey": kp.pub_b64 }))
            .collect();
        let body = json!({
            "username": acc.username,
            "auth": acc.make_auth("REGISTER", now_ms())?,
            "device": { "deviceId": acc.device_id, "name": acc.device_name },
            "bundle": {
                "identityKey": acc.ik.pub_b64,
                "identitySigningKey": acc.sk.pub_b64,
                "signedPreKey": { "publicKey": acc.spk.pub_b64, "signature": sig },
                "oneTimePreKeys": opk_list
            }
        });
        (format!("{}/api/register", st.store.server_url), body)
    };

    let resp = http_agent()
        .post(&url)
        .send_json(body)
        .map_err(|e| format!("Relay register failed: {e}"))?;
    if resp.status() >= 400 {
        return Err(format!("Server error {}", resp.status()));
    }
    Ok(())
}

fn replenish_opks(shared: &Arc<Mutex<SharedState>>, username: &str, count: usize) -> Result<(), String> {
    let (url, body) = {
        let mut st = shared.lock().unwrap();
        let acc = st
            .store
            .accounts
            .get_mut(username)
            .ok_or("Account not found")?;
        let batch = acc.generate_opks(count);
        let auth = acc.make_auth("OPKS", now_ms())?;
        st.store.save();
        (
            format!("{}/api/opks", st.store.server_url),
            json!({ "username": username, "auth": auth, "opks": batch }),
        )
    };

    http_agent()
        .post(&url)
        .send_json(body)
        .map_err(|e| format!("OPK upload failed: {e}"))?;
    shared
        .lock()
        .unwrap()
        .log(format!("Uploaded {} fresh One-Time PreKeys.", count));
    Ok(())
}

fn send_direct_message(
    shared: &Arc<Mutex<SharedState>>,
    username: &str,
    target: &str,
    body_obj: Value,
    is_control: bool,
) -> Result<(), String> {
    let (server_url, needs_x3dh) = {
        let st = shared.lock().unwrap();
        let acc = st.store.accounts.get(username).ok_or("Not logged in")?;
        (
            st.store.server_url.clone(),
            !acc.sessions.contains_key(target),
        )
    };

    if needs_x3dh {
        let bundle_url = format!("{}/api/bundle/{}", server_url, target);
        let bundle: Value = http_agent()
            .get(&bundle_url)
            .call()
            .map_err(|e| format!("Failed to fetch @{target} PreKey bundle: {e}"))?
            .into_json()
            .map_err(|e| format!("Invalid bundle JSON: {e}"))?;

        let mut st = shared.lock().unwrap();
        let acc = st.store.accounts.get_mut(username).unwrap();
        acc.x3dh_out(target, &bundle)?;
        st.log(format!("X3DH: Established E2EE session with @{target}."));
    }

    let payload = {
        let mut st = shared.lock().unwrap();
        let acc = st.store.accounts.get_mut(username).unwrap();
        let p = acc.encrypt_direct(target, &body_obj, is_control)?;
        st.store.save();
        p
    };

    let send_url = format!("{}/api/send", server_url);
    http_agent()
        .post(&send_url)
        .send_json(json!({
            "to": target,
            "payload": payload,
            "silent": is_control
        }))
        .map_err(|e| format!("Send failed: {e}"))?;

    Ok(())
}

fn send_group_message(
    shared: &Arc<Mutex<SharedState>>,
    username: &str,
    group_id: &str,
    msg_id: &str,
    text: &str,
) -> Result<(), String> {
    let (server_url, group, missing_members, dist_payload) = {
        let mut st = shared.lock().unwrap();
        let group = st
            .store
            .groups
            .get(group_id)
            .cloned()
            .ok_or("Group not found")?;
        let recipients: Vec<String> = group
            .members
            .iter()
            .filter(|m| !m.is_empty() && m.as_str() != username)
            .cloned()
            .collect();
        if recipients.is_empty() {
            return Err("Group has no other members".to_string());
        }

        let acc = st.store.accounts.get_mut(username).unwrap();
        let gstore = acc.sender_keys.entry(group_id.to_string()).or_default();
        if gstore.mine.is_none() {
            gstore.mine = Some(MySenderKey {
                chain_id: rand_hex(6),
                iteration: 0,
                chain_key_b64: b64_enc(&rand_bytes::<32>()),
                sig_kp: StoredKeyPair::generate(),
                distributed_to: Vec::new(),
            });
        }
        let my_sk = gstore.mine.as_ref().unwrap();
        let missing: Vec<String> = recipients
            .iter()
            .filter(|m| !my_sk.distributed_to.contains(m))
            .cloned()
            .collect();

        let dist = json!({
            "type": "SENDER_KEY_DIST",
            "group": {
                "id": group.id,
                "name": group.name,
                "epoch": group.epoch,
                "members": group.members
            },
            "senderKey": {
                "chainId": my_sk.chain_id,
                "iteration": my_sk.iteration,
                "chainKey": my_sk.chain_key_b64,
                "sigPubB64": my_sk.sig_kp.pub_b64
            }
        });
        st.store.save();
        (st.store.server_url.clone(), group, missing, dist)
    };

    for member in &missing_members {
        send_direct_message(
            shared,
            username,
            member,
            json!({ "from": username, "control": dist_payload, "ts": now_ms() }),
            true,
        )?;
        let mut st = shared.lock().unwrap();
        if let Some(my_sk) = st
            .store
            .accounts
            .get_mut(username)
            .and_then(|a| a.sender_keys.get_mut(group_id))
            .and_then(|g| g.mine.as_mut())
        {
            if !my_sk.distributed_to.contains(member) {
                my_sk.distributed_to.push(member.clone());
            }
        }
        st.store.save();
    }

    let (packet, recipients) = {
        let mut st = shared.lock().unwrap();
        let acc = st.store.accounts.get_mut(username).unwrap();
        let pkt = acc.encrypt_group_packet(
            &group.id,
            &group.name,
            group.epoch,
            &group.members,
            msg_id,
            text,
            now_ms(),
        )?;
        st.store.save();
        let recs: Vec<String> = group
            .members
            .into_iter()
            .filter(|m| m != username)
            .collect();
        (pkt, recs)
    };

    let url = format!("{}/api/group/send", server_url);
    http_agent()
        .post(&url)
        .send_json(json!({
            "recipients": recipients,
            "packet": packet,
            "silent": false
        }))
        .map_err(|e| format!("Group send failed: {e}"))?;

    Ok(())
}

fn poll_once(shared: &Arc<Mutex<SharedState>>, username: &str, active_chat: Option<String>) {
    let (url, auth, dev_id, dev_name, local_opk_count) = {
        let st = shared.lock().unwrap();
        let Some(acc) = st.store.accounts.get(username) else {
            return;
        };
        let Ok(auth) = acc.make_auth("POLL", now_ms()) else {
            return;
        };
        (
            format!("{}/api/messages/{}", st.store.server_url, username),
            auth,
            acc.device_id.clone(),
            acc.device_name.clone(),
            acc.opks.len(),
        )
    };

    let resp = match http_agent().post(&url).send_json(json!({
        "auth": auth,
        "device": { "deviceId": dev_id, "name": dev_name }
    })) {
        Ok(r) => r,
        Err(_) => {
            shared.lock().unwrap().connected = false;
            return;
        }
    };

    if resp.status() == 404 {
        let _ = sync_bundle(shared, username);
        return;
    }
    if resp.status() >= 400 {
        shared.lock().unwrap().connected = false;
        return;
    }

    let Ok(payload) = resp.into_json::<Value>() else {
        return;
    };

    {
        let mut st = shared.lock().unwrap();
        st.connected = true;
        if let Some(links) = payload.get("pendingLinks").and_then(|v| v.as_array()) {
            for l in links {
                if let (Some(code), Some(pub_b64)) = (
                    l.get("code").and_then(|v| v.as_str()),
                    l.get("pubB64").and_then(|v| v.as_str()),
                ) {
                    let dname = l
                        .get("deviceName")
                        .and_then(|v| v.as_str())
                        .unwrap_or("New Device")
                        .to_string();
                    st.pending_links.push(PendingLinkReq {
                        code: code.to_string(),
                        pub_b64: pub_b64.to_string(),
                        device_name: dname.clone(),
                    });
                    st.notify(
                        format!("Link request from '{}' (Press Ctrl+D to approve)", dname),
                        false,
                    );
                }
            }
        }
    }

    let server_opks = payload
        .get("opkCount")
        .and_then(|v| v.as_u64())
        .unwrap_or(local_opk_count as u64);
    if server_opks < 10 || local_opk_count < 10 {
        let _ = replenish_opks(shared, username, 20);
    }

    let Some(envelopes) = payload.get("messages").and_then(|v| v.as_array()) else {
        return;
    };

    let mut receipts_to_send: Vec<(String, Vec<String>, String, Option<String>)> = Vec::new();
    let mut profiles_to_send: Vec<String> = Vec::new();

    for item in envelopes {
        let Some(env) = item.get("payload") else {
            continue;
        };

        if env.get("type").and_then(|v| v.as_str()) == Some("GROUP_MSG") {
            if let Some(blob_id) = env.get("blobId").and_then(|v| v.as_str()) {
                let server_url = shared.lock().unwrap().store.server_url.clone();
                let blob_url = format!("{}/api/blob/{}", server_url, blob_id);
                if let Ok(blob_resp) = http_agent().get(&blob_url).call() {
                    if let Ok(packet) = blob_resp.into_json::<Value>() {
                        let mut st = shared.lock().unwrap();
                        let dec_res = st
                            .store
                            .accounts
                            .get_mut(username)
                            .unwrap()
                            .decrypt_group_packet(&packet);
                        match dec_res {
                            Ok(pt) => {
                                ingest_decrypted_message(
                                    &mut st,
                                    username,
                                    &pt,
                                    active_chat.as_deref(),
                                    &mut receipts_to_send,
                                    &mut profiles_to_send,
                                );
                            }
                            Err(e) => st.log(format!("Group decrypt err: {e}")),
                        }
                    }
                }
            }
            continue;
        }

        if env.get("type").and_then(|v| v.as_str()) == Some("SESSION_RESET") {
            if let Some(from) = env.get("from").and_then(|v| v.as_str()) {
                let mut st = shared.lock().unwrap();
                if let Some(acc) = st.store.accounts.get_mut(username) {
                    acc.sessions.remove(from);
                    st.store.save();
                    st.log(format!("Reset session with @{from}."));
                }
            }
            continue;
        }

        let dec_res = {
            let mut st = shared.lock().unwrap();
            st.store
                .accounts
                .get_mut(username)
                .unwrap()
                .decrypt_direct(env)
        };

        match dec_res {
            Ok((sender, pt)) => {
                let mut st = shared.lock().unwrap();
                if let Some(ctl) = pt.get("control") {
                    match ctl.get("type").and_then(|v| v.as_str()) {
                        Some("SENDER_KEY_DIST") => {
                            if let (Some(grp), Some(sk)) =
                                (ctl.get("group"), ctl.get("senderKey"))
                            {
                                let gid = grp["id"].as_str().unwrap_or("").to_string();
                                let gname = grp["name"].as_str().unwrap_or("Group").to_string();
                                let epoch = grp["epoch"].as_u64().unwrap_or(1);
                                let mut members: Vec<String> = grp["members"]
                                    .as_array()
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|v| v.as_str().map(String::from))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                if !members.contains(&username.to_string()) {
                                    members.push(username.to_string());
                                }

                                st.store.groups.insert(
                                    gid.clone(),
                                    GroupInfo {
                                        id: gid.clone(),
                                        name: gname.clone(),
                                        epoch,
                                        members,
                                    },
                                );
                                st.ensure_peer(&gid, username);

                                if let Some(acc) = st.store.accounts.get_mut(username) {
                                    let gstore =
                                        acc.sender_keys.entry(gid.clone()).or_default();
                                    gstore.peers.insert(
                                        sender.clone(),
                                        PeerSenderKey {
                                            chain_id: sk["chainId"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_string(),
                                            iteration: sk["iteration"].as_u64().unwrap_or(0),
                                            chain_key_b64: sk["chainKey"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_string(),
                                            sig_pub_b64: sk["sigPubB64"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_string(),
                                            skipped: HashMap::new(),
                                        },
                                    );
                                }
                                st.store.save();
                                st.log(format!("Stored SenderKey from @{sender} for {gname}."));
                            }
                        }
                        Some("RECEIPT") => {
                            let status = ctl["status"].as_str().unwrap_or("delivered");
                            let thread_id = ctl["groupId"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&sender)
                                .to_string();
                            let ids: Vec<String> = ctl["msgIds"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if let Some(msgs) = st.store.messages.get_mut(&thread_id) {
                                for m in msgs.iter_mut() {
                                    if m.is_me && ids.contains(&m.msg_id) {
                                        if status == "read"
                                            || (status == "delivered" && m.status != "read")
                                        {
                                            m.status = status.to_string();
                                        }
                                    }
                                }
                                st.store.save();
                            }
                        }
                        _ => {}
                    }
                } else {
                    ingest_decrypted_message(
                        &mut st,
                        username,
                        &pt,
                        active_chat.as_deref(),
                        &mut receipts_to_send,
                        &mut profiles_to_send,
                    );
                }
            }
            Err(e) => {
                shared.lock().unwrap().log(format!("Decrypt err: {e}"));
            }
        }
    }

    for (to, ids, status, gid) in receipts_to_send {
        let _ = send_direct_message(
            shared,
            username,
            &to,
            json!({
                "from": username,
                "control": {
                    "type": "RECEIPT",
                    "status": status,
                    "msgIds": ids,
                    "groupId": gid
                },
                "ts": now_ms()
            }),
            true,
        );
    }

    for peer in profiles_to_send {
        let prof = shared
            .lock()
            .unwrap()
            .store
            .profiles
            .get(username)
            .cloned()
            .unwrap_or_default();
        let ctl_text = format!(
            "{}{}",
            CTL_PREFIX,
            json!({
                "type": "profile",
                "name": prof.name,
                "desc": prof.desc,
                "updatedAt": now_ms()
            })
        );
        let _ = send_direct_message(
            shared,
            username,
            &peer,
            json!({
                "msgId": format!("ctl-{}", rand_hex(4)),
                "from": username,
                "text": ctl_text,
                "img": Value::Null,
                "ts": now_ms()
            }),
            true,
        );
    }
}

fn ingest_decrypted_message(
    st: &mut SharedState,
    my_user: &str,
    pt: &Value,
    active_chat: Option<&str>,
    receipts: &mut Vec<(String, Vec<String>, String, Option<String>)>,
    profiles_to_send: &mut Vec<String>,
) {
    let from = pt["from"].as_str().unwrap_or("").to_string();
    if from.is_empty() {
        return;
    }
    let text = pt["text"].as_str().unwrap_or("").to_string();
    let msg_id = pt["msgId"].as_str().unwrap_or("").to_string();
    let ts = pt["ts"].as_i64().unwrap_or_else(now_ms);
    let has_img = !pt.get("img").map(|v| v.is_null()).unwrap_or(true);

    let group_id = pt
        .get("group")
        .and_then(|g| g.get("id"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let thread_id = group_id.clone().unwrap_or_else(|| from.clone());

    st.presence.insert(
        from.clone(),
        PresenceInfo {
            online: true,
            last_seen: now_ms(),
        },
    );

    if let Some(raw_ctl) = text.strip_prefix(CTL_PREFIX) {
        if let Ok(ctl) = serde_json::from_str::<Value>(raw_ctl) {
            match ctl.get("type").and_then(|v| v.as_str()) {
                Some("profile") => {
                    st.store.profiles.insert(
                        from.clone(),
                        PeerProfile {
                            name: ctl["name"].as_str().unwrap_or("").to_string(),
                            desc: ctl["desc"].as_str().unwrap_or("").to_string(),
                        },
                    );
                    st.store.save();
                    if !st.profile_sent_to.contains(&from) {
                        st.profile_sent_to.insert(from.clone());
                        profiles_to_send.push(from);
                    }
                }
                Some("typing") => {
                    let state = ctl["state"].as_bool().unwrap_or(false);
                    let entry = st.typing.entry(thread_id).or_default();
                    if state {
                        entry.insert(from, now_ms() + 3800);
                    } else {
                        entry.remove(&from);
                    }
                }
                Some("presence") => {
                    let online = ctl["status"].as_str() != Some("offline");
                    st.presence.insert(
                        from,
                        PresenceInfo {
                            online,
                            last_seen: now_ms(),
                        },
                    );
                }
                _ => {}
            }
        }
        return;
    }

    if let Some(grp) = pt.get("group").filter(|v| !v.is_null()) {
        if let Some(gid) = grp.get("id").and_then(|v| v.as_str()) {
            let mut members: Vec<String> = grp["members"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if !members.contains(&my_user.to_string()) {
                members.push(my_user.to_string());
            }
            if !members.contains(&from) {
                members.push(from.clone());
            }
            st.store.groups.insert(
                gid.to_string(),
                GroupInfo {
                    id: gid.to_string(),
                    name: grp["name"].as_str().unwrap_or("Group Chat").to_string(),
                    epoch: grp["epoch"].as_u64().unwrap_or(1),
                    members,
                },
            );
        }
    }

    if let Some(tmap) = st.typing.get_mut(&thread_id) {
        tmap.remove(&from);
    }

    st.ensure_peer(&thread_id, my_user);
    let is_active = active_chat == Some(thread_id.as_str());

    if let Some(msgs) = st.store.messages.get_mut(&thread_id) {
        msgs.push(ChatMessage {
            msg_id: msg_id.clone(),
            who: from.clone(),
            text: text.clone(),
            has_img,
            ts,
            status: "read".to_string(),
            is_me: false,
            read_sent: is_active,
        });
    }

    if !msg_id.is_empty() {
        receipts.push((
            from.clone(),
            vec![msg_id],
            if is_active { "read" } else { "delivered" }.to_string(),
            group_id,
        ));
    }

    if is_active {
        st.store.unreads.insert(thread_id.clone(), 0);
    } else {
        *st.store.unreads.entry(thread_id.clone()).or_insert(0) += 1;
        let preview = if text.is_empty() { "[Photo]" } else { &text };
        st.notify(format!("New message from @{from}: {preview}"), false);
    }

    st.store.peers.retain(|p| p != &thread_id);
    st.store.peers.insert(0, thread_id);
    st.store.save();
}

// ============================================================================
// TUI UI MODES & APPLICATION CONTROLLER
// ============================================================================

#[derive(PartialEq, Clone, Copy)]
enum FocusArea {
    Sidebar,
    Composer,
}

#[derive(PartialEq, Clone)]
enum Modal {
    None,
    Login,
    LinkAccount {
        code: String,
        priv_kp: StoredKeyPair,
        link_url: String,
        target_user: String,
    },
    NewChat,
    NewGroup {
        step: usize,
        name: String,
        members: String,
    },
    SafetyNumber,
    EditProfile {
        step: usize,
        name: String,
        bio: String,
    },
    Devices {
        link_input: String,
    },
    ServerMenu {
        selected: usize,
        adding: bool,
        add_step: usize,
        new_url: String,
        new_name: String,
    },
    Logout {
        selected: usize,
    },
    Logs,
}

struct TuiApp {
    shared: Arc<Mutex<SharedState>>,
    focus: FocusArea,
    modal: Modal,
    input_buf: String,
    composer_buf: String,
    sidebar_state: ListState,
    active_chat: Option<String>,
    chat_scroll_offset: u16,
    last_typing_sent: Option<Instant>,
    should_quit: Arc<AtomicBool>,
}

impl TuiApp {
    fn new(shared: Arc<Mutex<SharedState>>, should_quit: Arc<AtomicBool>) -> Self {
        let (has_user, first_peer) = {
            let st = shared.lock().unwrap();
            (
                st.store.active_user.is_some(),
                st.store.peers.first().cloned(),
            )
        };

        let mut sidebar_state = ListState::default();
        if first_peer.is_some() {
            sidebar_state.select(Some(0));
        }

        Self {
            shared,
            focus: if first_peer.is_some() {
                FocusArea::Composer
            } else {
                FocusArea::Sidebar
            },
            modal: if has_user { Modal::None } else { Modal::Login },
            input_buf: String::new(),
            composer_buf: String::new(),
            sidebar_state,
            active_chat: first_peer,
            chat_scroll_offset: 0,
            last_typing_sent: None,
            should_quit,
        }
    }

    fn my_username(&self) -> Option<String> {
        self.shared.lock().unwrap().store.active_user.clone()
    }

    fn open_server_menu(&mut self) {
        let selected = {
            let st = self.shared.lock().unwrap();
            st.store
                .servers
                .iter()
                .position(|s| s.url == st.store.server_url)
                .unwrap_or(0)
        };
        self.modal = Modal::ServerMenu {
            selected,
            adding: false,
            add_step: 0,
            new_url: String::new(),
            new_name: String::new(),
        };
    }

    fn logout_current(&mut self) {
        let prev_user = {
            let mut st = self.shared.lock().unwrap();
            let prev = st.store.active_user.take();
            st.connected = false;
            st.presence.clear();
            st.typing.clear();
            st.active_devices.clear();
            st.pending_links.clear();
            st.profile_sent_to.clear();
            st.store.save();
            if let Some(ref u) = prev {
                st.log(format!("Signed out of @{u}."));
                st.notify(format!("Signed out of @{u}"), false);
            }
            prev
        };
        self.active_chat = None;
        self.composer_buf.clear();
        self.input_buf = prev_user.unwrap_or_default();
        self.modal = Modal::Login;
    }

    fn switch_active_server(&self, url: String) {
        let user = {
            let mut st = self.shared.lock().unwrap();
            st.store.server_url = url.clone();
            st.connected = false;
            st.store.save();
            st.log(format!("Switched relay server to {url}"));
            st.notify(format!("Connected to {url}"), false);
            st.store.active_user.clone()
        };

        if let Some(u) = user {
            let shared = Arc::clone(&self.shared);
            thread::spawn(move || match sync_bundle(&shared, &u) {
                Ok(_) => {
                    let mut st = shared.lock().unwrap();
                    st.connected = true;
                    st.log("Identity synced with selected relay.");
                }
                Err(e) => {
                    let mut st = shared.lock().unwrap();
                    st.connected = false;
                    st.notify(e, true);
                }
            });
        }
    }

    fn select_chat(&mut self, chat_id: String) {
        let my_user = match self.my_username() {
            Some(u) => u,
            None => return,
        };
        let mut receipts = Vec::new();
        {
            let mut st = self.shared.lock().unwrap();
            st.ensure_peer(&chat_id, &my_user);
            st.store.unreads.insert(chat_id.clone(), 0);
            if let Some(idx) = st.store.peers.iter().position(|p| p == &chat_id) {
                self.sidebar_state.select(Some(idx));
            }
            if let Some(msgs) = st.store.messages.get_mut(&chat_id) {
                let mut by_sender: HashMap<String, Vec<String>> = HashMap::new();
                for m in msgs.iter_mut() {
                    if !m.is_me && !m.msg_id.is_empty() && !m.read_sent {
                        m.read_sent = true;
                        by_sender
                            .entry(m.who.clone())
                            .or_default()
                            .push(m.msg_id.clone());
                    }
                }
                for (sender, ids) in by_sender {
                    receipts.push((
                        sender,
                        ids,
                        if is_group(&chat_id) {
                            Some(chat_id.clone())
                        } else {
                            None
                        },
                    ));
                }
            }
            st.store.save();
        }
        self.active_chat = Some(chat_id);
        self.chat_scroll_offset = 0;

        for (sender, ids, gid) in receipts {
            let shared = Arc::clone(&self.shared);
            let me = my_user.clone();
            thread::spawn(move || {
                let _ = send_direct_message(
                    &shared,
                    &me,
                    &sender,
                    json!({
                        "from": me,
                        "control": {
                            "type": "RECEIPT",
                            "status": "read",
                            "msgIds": ids,
                            "groupId": gid
                        },
                        "ts": now_ms()
                    }),
                    true,
                );
            });
        }
    }

    fn submit_login(&mut self) {
        let username = self.input_buf.trim().trim_start_matches('@').to_string();
        if !(2..=32).contains(&username.len())
            || !username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            self.shared
                .lock()
                .unwrap()
                .notify("Username must be 2–32 alphanumeric characters.", true);
            return;
        }

        {
            let mut st = self.shared.lock().unwrap();
            if !st.store.accounts.contains_key(&username) {
                let acc = CryptoAccount::generate(&username);
                st.store.accounts.insert(username.clone(), acc);
                st.log(format!("Generated P-256 Identity & 20 OPKs for @{username}."));
            }
            st.store.active_user = Some(username.clone());
            st.store.save();
            st.notify(format!("Signed in as @{username}"), false);
        }

        self.input_buf.clear();
        self.modal = Modal::None;
        self.focus = FocusArea::Composer;

        let shared = Arc::clone(&self.shared);
        let u = username.clone();
        thread::spawn(move || match sync_bundle(&shared, &u) {
            Ok(_) => {
                let mut st = shared.lock().unwrap();
                st.connected = true;
                st.log("Identity synced with relay.");
            }
            Err(e) => {
                let mut st = shared.lock().unwrap();
                st.connected = false;
                st.notify(e, true);
            }
        });
    }

    fn send_current_message(&mut self) {
        let text = self.composer_buf.trim().to_string();
        if text.is_empty() {
            return;
        }
        let Some(target) = self.active_chat.clone() else {
            self.shared
                .lock()
                .unwrap()
                .notify("Select or add a chat first (Ctrl+N).", true);
            return;
        };
        let Some(me) = self.my_username() else {
            return;
        };

        self.composer_buf.clear();
        self.last_typing_sent = None;
        self.chat_scroll_offset = 0;

        let msg_id = format!("{}-{}", now_ms(), rand_hex(4));
        {
            let mut st = self.shared.lock().unwrap();
            st.ensure_peer(&target, &me);
            if let Some(msgs) = st.store.messages.get_mut(&target) {
                msgs.push(ChatMessage {
                    msg_id: msg_id.clone(),
                    who: me.clone(),
                    text: text.clone(),
                    has_img: false,
                    ts: now_ms(),
                    status: "queued".to_string(),
                    is_me: true,
                    read_sent: true,
                });
            }
            st.store.peers.retain(|p| p != &target);
            st.store.peers.insert(0, target.clone());
            st.store.save();
        }
        self.sidebar_state.select(Some(0));

        let shared = Arc::clone(&self.shared);
        thread::spawn(move || {
            let res = if is_group(&target) {
                send_group_message(&shared, &me, &target, &msg_id, &text)
            } else {
                send_direct_message(
                    &shared,
                    &me,
                    &target,
                    json!({
                        "msgId": msg_id,
                        "from": me,
                        "text": text,
                        "img": Value::Null,
                        "ts": now_ms()
                    }),
                    false,
                )
            };

            let mut st = shared.lock().unwrap();
            match res {
                Ok(_) => {
                    st.connected = true;
                    if let Some(msgs) = st.store.messages.get_mut(&target) {
                        if let Some(m) = msgs.iter_mut().find(|m| m.msg_id == msg_id) {
                            if m.status == "queued" {
                                m.status = "delivered".to_string();
                            }
                        }
                    }
                    st.store.save();
                }
                Err(e) => {
                    st.notify(e.clone(), true);
                    st.log(format!("Send failed: {e}"));
                    if let Some(msgs) = st.store.messages.get_mut(&target) {
                        if let Some(m) = msgs.iter_mut().find(|m| m.msg_id == msg_id) {
                            m.status = "failed".to_string();
                        }
                    }
                    st.store.save();
                }
            }
        });
    }

    fn maybe_send_typing(&mut self) {
        let Some(target) = self.active_chat.clone() else {
            return;
        };
        if is_group(&target) {
            return;
        }
        let Some(me) = self.my_username() else {
            return;
        };
        if self
            .last_typing_sent
            .map(|t| t.elapsed() < Duration::from_secs(2))
            .unwrap_or(false)
        {
            return;
        }
        self.last_typing_sent = Some(Instant::now());

        let shared = Arc::clone(&self.shared);
        thread::spawn(move || {
            let ctl_text = format!("{}{}", CTL_PREFIX, json!({ "type": "typing", "state": true }));
            let _ = send_direct_message(
                &shared,
                &me,
                &target,
                json!({
                    "msgId": format!("ctl-{}", rand_hex(4)),
                    "from": me,
                    "text": ctl_text,
                    "img": Value::Null,
                    "ts": now_ms()
                }),
                true,
            );
        });
    }

    fn handle_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        if mods.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            self.should_quit.store(true, Ordering::Relaxed);
            return;
        }

        if self.modal != Modal::None {
            self.handle_modal_key(code, mods);
            return;
        }

        if mods.contains(KeyModifiers::CONTROL) {
            match code {
                KeyCode::Char('n') => {
                    self.input_buf.clear();
                    self.modal = Modal::NewChat;
                    return;
                }
                KeyCode::Char('o') => {
                    self.modal = Modal::Logout { selected: 0 };
                    return;
                }
                KeyCode::Char('g') => {
                    self.input_buf.clear();
                    self.modal = Modal::NewGroup {
                        step: 0,
                        name: String::new(),
                        members: String::new(),
                    };
                    return;
                }
                KeyCode::Char('k') => {
                    self.modal = Modal::SafetyNumber;
                    return;
                }
                KeyCode::Char('p') => {
                    let (n, b) = {
                        let st = self.shared.lock().unwrap();
                        let me = st.store.active_user.clone().unwrap_or_default();
                        let prof = st.store.profiles.get(&me).cloned().unwrap_or_default();
                        (prof.name, prof.desc)
                    };
                    self.input_buf = n.clone();
                    self.modal = Modal::EditProfile {
                        step: 0,
                        name: n,
                        bio: b,
                    };
                    return;
                }
                KeyCode::Char('d') => {
                    self.refresh_devices_async();
                    self.modal = Modal::Devices {
                        link_input: String::new(),
                    };
                    return;
                }
                KeyCode::Char('l') => {
                    self.modal = Modal::Logs;
                    return;
                }
                KeyCode::Char('s') => {
                    self.open_server_menu();
                    return;
                }
                KeyCode::Char('q') => {
                    self.should_quit.store(true, Ordering::Relaxed);
                    return;
                }
                _ => {}
            }
        }

        match code {
            KeyCode::Tab => {
                self.focus = match self.focus {
                    FocusArea::Sidebar => FocusArea::Composer,
                    FocusArea::Composer => FocusArea::Sidebar,
                };
            }
            KeyCode::Esc => {
                self.focus = FocusArea::Sidebar;
            }
            KeyCode::PageUp => {
                self.chat_scroll_offset = self.chat_scroll_offset.saturating_add(5);
            }
            KeyCode::PageDown => {
                self.chat_scroll_offset = self.chat_scroll_offset.saturating_sub(5);
            }
            _ => match self.focus {
                FocusArea::Sidebar => self.handle_sidebar_key(code),
                FocusArea::Composer => self.handle_composer_key(code),
            },
        }
    }

    fn handle_sidebar_key(&mut self, code: KeyCode) {
        let peers = self.shared.lock().unwrap().store.peers.clone();
        if peers.is_empty() {
            if code == KeyCode::Enter || code == KeyCode::Char('n') {
                self.input_buf.clear();
                self.modal = Modal::NewChat;
            }
            return;
        }
        let len = peers.len();
        let cur = self.sidebar_state.selected().unwrap_or(0);
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                let next = if cur == 0 { len - 1 } else { cur - 1 };
                self.sidebar_state.select(Some(next));
                self.select_chat(peers[next].clone());
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let next = (cur + 1) % len;
                self.sidebar_state.select(Some(next));
                self.select_chat(peers[next].clone());
            }
            KeyCode::Enter => {
                if let Some(p) = peers.get(cur) {
                    self.select_chat(p.clone());
                    self.focus = FocusArea::Composer;
                }
            }
            _ => {}
        }
    }

    fn handle_composer_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => {
                self.send_current_message();
            }
            KeyCode::Backspace => {
                self.composer_buf.pop();
            }
            KeyCode::Char(c) => {
                self.composer_buf.push(c);
                self.maybe_send_typing();
            }
            _ => {}
        }
    }

    fn handle_modal_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        match &mut self.modal {
            Modal::Login => match code {
                KeyCode::Enter => self.submit_login(),
                KeyCode::Char('s') if mods.contains(KeyModifiers::CONTROL) => {
                    self.open_server_menu();
                }
                KeyCode::Char('l') if mods.contains(KeyModifiers::CONTROL) => {
                    let link_code = rand_hex(12);
                    let priv_kp = StoredKeyPair::generate();
                    let server_url = self.shared.lock().unwrap().store.server_url.clone();
                    let link_url = format!(
                        "{}/#link={}:{}",
                        server_url,
                        link_code,
                        priv_kp
                            .pub_b64
                            .replace('+', "%2B")
                            .replace('/', "%2F")
                            .replace('=', "%3D")
                    );
                    self.input_buf.clear();
                    self.modal = Modal::LinkAccount {
                        code: link_code,
                        priv_kp,
                        link_url,
                        target_user: String::new(),
                    };
                }
                KeyCode::Backspace => {
                    self.input_buf.pop();
                }
                KeyCode::Char(c) => self.input_buf.push(c),
                _ => {}
            },
            Modal::Logout { selected } => {
                let accounts: Vec<String> = {
                    let mut list: Vec<String> = self
                        .shared
                        .lock()
                        .unwrap()
                        .store
                        .accounts
                        .keys()
                        .cloned()
                        .collect();
                    list.sort();
                    list
                };
                let total = accounts.len() + 1;
                match code {
                    KeyCode::Esc => self.modal = Modal::None,
                    KeyCode::Up | KeyCode::Char('k') => {
                        *selected = if *selected == 0 { total - 1 } else { *selected - 1 };
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        *selected = (*selected + 1) % total;
                    }
                    KeyCode::Enter => {
                        if *selected == 0 {
                            self.logout_current();
                        } else if let Some(target_user) = accounts.get(*selected - 1).cloned() {
                            self.logout_current();
                            self.input_buf = target_user;
                            self.submit_login();
                        }
                    }
                    _ => {}
                }
            },
            Modal::LinkAccount {
                code: link_code,
                priv_kp,
                link_url: _,
                target_user,
            } => match code {
                KeyCode::Esc => {
                    self.input_buf.clear();
                    self.modal = Modal::Login;
                }
                KeyCode::Enter => {
                    let target = target_user.trim().trim_start_matches('@').to_string();
                    if !target.is_empty() {
                        let server_url = self.shared.lock().unwrap().store.server_url.clone();
                        let req_url = format!("{}/api/device/request-link", server_url);
                        let req_body = json!({
                            "username": target,
                            "code": link_code.clone(),
                            "pubB64": priv_kp.pub_b64.clone(),
                            "deviceName": format!("Singal TUI ({})", std::env::consts::OS)
                        });
                        let shared = Arc::clone(&self.shared);
                        thread::spawn(move || match http_agent().post(&req_url).send_json(req_body) {
                            Ok(r) if r.status() < 400 => {
                                shared.lock().unwrap().notify(
                                    format!("Link request sent to @{target}! Approve it on your logged-in device."),
                                    false,
                                );
                            }
                            _ => {
                                shared
                                    .lock()
                                    .unwrap()
                                    .notify("Failed to send link request.", true);
                            }
                        });
                    }
                }
                KeyCode::Backspace => {
                    target_user.pop();
                }
                KeyCode::Char(c) => target_user.push(c),
                _ => {}
            },
            Modal::NewChat => match code {
                KeyCode::Esc => self.modal = Modal::None,
                KeyCode::Enter => {
                    let peer = self.input_buf.trim().trim_start_matches('@').to_string();
                    self.input_buf.clear();
                    self.modal = Modal::None;
                    if !peer.is_empty() && Some(peer.clone()) != self.my_username() {
                        self.select_chat(peer);
                        self.focus = FocusArea::Composer;
                    }
                }
                KeyCode::Backspace => {
                    self.input_buf.pop();
                }
                KeyCode::Char(c) => self.input_buf.push(c),
                _ => {}
            },
            Modal::NewGroup {
                step,
                name,
                members,
            } => match code {
                KeyCode::Esc => self.modal = Modal::None,
                KeyCode::Enter => {
                    if *step == 0 {
                        if !name.trim().is_empty() {
                            *step = 1;
                        }
                    } else {
                        let gname = name.trim().to_string();
                        let me = self.shared.lock().unwrap().store.active_user.clone().unwrap_or_default();
                        let mut mems: Vec<String> = members
                            .split(',')
                            .map(|s| s.trim().trim_start_matches('@').to_string())
                            .filter(|s| !s.is_empty() && s != &me)
                            .collect();
                        mems.insert(0, me.clone());
                        mems.dedup();
                        if mems.len() >= 2 {
                            let gid = format!("grp:{}", rand_hex(4));
                            {
                                let mut st = self.shared.lock().unwrap();
                                st.store.groups.insert(
                                    gid.clone(),
                                    GroupInfo {
                                        id: gid.clone(),
                                        name: gname,
                                        epoch: 1,
                                        members: mems,
                                    },
                                );
                                st.ensure_peer(&gid, &me);
                                st.store.save();
                            }
                            self.modal = Modal::None;
                            self.select_chat(gid);
                            self.focus = FocusArea::Composer;
                        } else {
                            self.shared
                                .lock()
                                .unwrap()
                                .notify("Add at least one member.", true);
                        }
                    }
                }
                KeyCode::Backspace => {
                    if *step == 0 {
                        name.pop();
                    } else {
                        members.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if *step == 0 {
                        name.push(c);
                    } else {
                        members.push(c);
                    }
                }
                _ => {}
            },
            Modal::EditProfile { step, name, bio } => match code {
                KeyCode::Esc => self.modal = Modal::None,
                KeyCode::Enter => {
                    if *step == 0 {
                        *step = 1;
                    } else {
                        let n = name.trim().to_string();
                        let b = bio.trim().to_string();
                        if let Some(me) = self.my_username() {
                            let mut st = self.shared.lock().unwrap();
                            st.store.profiles.insert(
                                me,
                                PeerProfile {
                                    name: n,
                                    desc: b,
                                },
                            );
                            st.profile_sent_to.clear();
                            st.store.save();
                            st.notify("Profile updated!", false);
                        }
                        self.modal = Modal::None;
                    }
                }
                KeyCode::Backspace => {
                    if *step == 0 {
                        name.pop();
                    } else {
                        bio.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if *step == 0 {
                        name.push(c);
                    } else {
                        bio.push(c);
                    }
                }
                _ => {}
            },
            Modal::Devices { link_input } => match code {
                KeyCode::Esc => self.modal = Modal::None,
                KeyCode::Enter => {
                    let raw = link_input.trim().to_string();
                    if let Some(idx) = raw.find("link=") {
                        let rest = &raw[idx + 5..];
                        let parts: Vec<&str> = rest.split(':').collect();
                        if parts.len() == 2 {
                            let lcode = parts[0].to_string();
                            let pub_b64 = parts[1]
                                .replace("%2B", "+")
                                .replace("%2F", "/")
                                .replace("%3D", "=");
                            link_input.clear();
                            self.approve_link(&lcode, &pub_b64);
                        }
                    } else {
                        let pending = self.shared.lock().unwrap().pending_links.first().cloned();
                        if let Some(req) = pending {
                            self.approve_link(&req.code, &req.pub_b64);
                            self.shared.lock().unwrap().pending_links.remove(0);
                        }
                    }
                }
                KeyCode::Backspace => {
                    link_input.pop();
                }
                KeyCode::Char(c) => link_input.push(c),
                _ => {}
            },
            Modal::ServerMenu {
                selected,
                adding,
                add_step,
                new_url,
                new_name,
            } => {
                if *adding {
                    match code {
                        KeyCode::Esc => {
                            *adding = false;
                            *add_step = 0;
                            new_url.clear();
                            new_name.clear();
                        }
                        KeyCode::Enter => {
                            if *add_step == 0 {
                                if normalize_url(new_url).is_some() {
                                    *add_step = 1;
                                } else {
                                    self.shared
                                        .lock()
                                        .unwrap()
                                        .notify("Enter a valid server URL or IP:port", true);
                                }
                            } else if let Some(url) = normalize_url(new_url) {
                                let label = if new_name.trim().is_empty() {
                                    url.clone()
                                } else {
                                    new_name.trim().to_string()
                                };
                                {
                                    let mut st = self.shared.lock().unwrap();
                                    if let Some(existing) =
                                        st.store.servers.iter_mut().find(|s| s.url == url)
                                    {
                                        existing.name = label;
                                    } else {
                                        st.store.servers.push(ServerEntry {
                                            name: label,
                                            url: url.clone(),
                                            auto_discovered: false,
                                        });
                                    }
                                    *selected = st
                                        .store
                                        .servers
                                        .iter()
                                        .position(|s| s.url == url)
                                        .unwrap_or(0);
                                    st.store.save();
                                    st.notify(format!("Saved server {url}"), false);
                                }
                                *adding = false;
                                *add_step = 0;
                                new_url.clear();
                                new_name.clear();
                            }
                        }
                        KeyCode::Backspace => {
                            if *add_step == 0 {
                                new_url.pop();
                            } else {
                                new_name.pop();
                            }
                        }
                        KeyCode::Char(c) => {
                            if *add_step == 0 {
                                new_url.push(c);
                            } else {
                                new_name.push(c);
                            }
                        }
                        _ => {}
                    }
                } else {
                    let count = self.shared.lock().unwrap().store.servers.len();
                    if count > 0 && *selected >= count {
                        *selected = count - 1;
                    }
                    match code {
                        KeyCode::Esc => {
                            self.modal = if self.my_username().is_some() {
                                Modal::None
                            } else {
                                Modal::Login
                            };
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            if count > 0 {
                                *selected = if *selected == 0 {
                                    count - 1
                                } else {
                                    *selected - 1
                                };
                            }
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            if count > 0 {
                                *selected = (*selected + 1) % count;
                            }
                        }
                        KeyCode::Char('a') | KeyCode::Char('n') => {
                            *adding = true;
                            *add_step = 0;
                            new_url.clear();
                            new_name.clear();
                        }
                        KeyCode::Char('r') => {
                            scan_lan_servers_async(Arc::clone(&self.shared), true);
                        }
                        KeyCode::Char('d') | KeyCode::Delete => {
                            let mut st = self.shared.lock().unwrap();
                            if st.store.servers.len() <= 1 {
                                st.notify("Cannot delete the last remaining server.", true);
                            } else if *selected < st.store.servers.len() {
                                let removed = st.store.servers.remove(*selected);
                                if *selected >= st.store.servers.len() {
                                    *selected = st.store.servers.len() - 1;
                                }
                                let fallback = if st.store.server_url == removed.url {
                                    Some(st.store.servers[0].url.clone())
                                } else {
                                    None
                                };
                                st.store.save();
                                st.notify(format!("Removed {}", removed.url), false);
                                drop(st);
                                if let Some(fb) = fallback {
                                    self.switch_active_server(fb);
                                }
                            }
                        }
                        KeyCode::Enter => {
                            let chosen = {
                                let st = self.shared.lock().unwrap();
                                st.store.servers.get(*selected).map(|s| s.url.clone())
                            };
                            if let Some(url) = chosen {
                                self.switch_active_server(url);
                                self.modal = if self.my_username().is_some() {
                                    Modal::None
                                } else {
                                    Modal::Login
                                };
                            }
                        }
                        _ => {}
                    }
                }
            }
            Modal::SafetyNumber | Modal::Logs => {
                if code == KeyCode::Esc || code == KeyCode::Enter {
                    self.modal = Modal::None;
                }
            }
            Modal::None => {}
        }
    }

    fn approve_link(&self, code: &str, target_pub_b64: &str) {
        let Some(me) = self.my_username() else {
            return;
        };
        let (server_url, sealed_res) = {
            let st = self.shared.lock().unwrap();
            let acc = st.store.accounts.get(&me).unwrap();
            let payload = json!({
                "username": me,
                "cryptoState": {
                    "opkCounter": acc.opk_counter,
                    "trustedKeys": acc.trusted_keys,
                    "ik": { "pub": acc.ik.pub_b64 },
                    "sk": { "pub": acc.sk.pub_b64 },
                    "spk": { "pub": acc.spk.pub_b64 }
                }
            });
            (
                st.store.server_url.clone(),
                seal_header(target_pub_b64, &payload),
            )
        };

        if let Ok(sealed) = sealed_res {
            let url = format!("{}/api/device/provision", server_url);
            let code_owned = code.to_string();
            let shared = Arc::clone(&self.shared);
            thread::spawn(move || {
                match http_agent()
                    .post(&url)
                    .send_json(json!({ "code": code_owned, "payload": sealed }))
                {
                    Ok(r) if r.status() < 400 => {
                        shared
                            .lock()
                            .unwrap()
                            .notify("Approved & provisioned linked device!", false);
                    }
                    _ => {
                        shared
                            .lock()
                            .unwrap()
                            .notify("Failed to provision device.", true);
                    }
                }
            });
        }
    }

    fn refresh_devices_async(&self) {
        let Some(me) = self.my_username() else {
            return;
        };
        let shared = Arc::clone(&self.shared);
        thread::spawn(move || {
            let (url, auth) = {
                let st = shared.lock().unwrap();
                let Some(acc) = st.store.accounts.get(&me) else {
                    return;
                };
                let Ok(auth) = acc.make_auth("DEVICES", now_ms()) else {
                    return;
                };
                (format!("{}/api/devices/{}", st.store.server_url, me), auth)
            };
            if let Ok(resp) = http_agent().post(&url).send_json(json!({ "auth": auth })) {
                if let Ok(val) = resp.into_json::<Value>() {
                    if let Some(arr) = val.get("devices").and_then(|v| v.as_array()) {
                        let list: Vec<DeviceInfo> = arr
                            .iter()
                            .map(|d| DeviceInfo {
                                device_id: d["deviceId"].as_str().unwrap_or("").to_string(),
                                name: d["name"].as_str().unwrap_or("Device").to_string(),
                                last_seen: d["lastSeen"].as_i64().unwrap_or(0),
                            })
                            .collect();
                        shared.lock().unwrap().active_devices = list;
                    }
                }
            }
        });
    }
}

// ============================================================================
// UI RENDERING (RATATUI)
// ============================================================================

fn render_ui(f: &mut Frame, app: &mut TuiApp) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG_BODY)), area);

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(area);

    render_top_bar(f, app, root[0]);
    render_workspace(f, app, root[1]);
    render_bottom_bar(f, app, root[2]);

    if let Some((text, is_err, exp)) = &app.shared.lock().unwrap().toast {
        if Instant::now() < *exp {
            let w = (text.len() as u16 + 4).min(area.width.saturating_sub(4));
            let toast_rect = Rect::new(area.width.saturating_sub(w + 2), 1, w, 3);
            f.render_widget(Clear, toast_rect);
            let border_color = if *is_err { DANGER } else { PRIMARY };
            let p = Paragraph::new(text.as_str())
                .style(Style::default().fg(TEXT).bg(BG_ELEVATED))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(border_color)),
                );
            f.render_widget(p, toast_rect);
        }
    }

    render_modal(f, app, area);
}

fn render_top_bar(f: &mut Frame, app: &TuiApp, area: Rect) {
    let st = app.shared.lock().unwrap();
    let (dot, dot_color) = if st.connected {
        ("● ONLINE", SUCCESS)
    } else {
        ("● OFFLINE", DANGER)
    };
    let user_str = st
        .store
        .active_user
        .as_deref()
        .map(|u| format!("@{u}"))
        .unwrap_or_else(|| "Not signed in".to_string());

    let scan_badge = if st.scanning_lan {
        "  [Scanning LAN :9000...]"
    } else {
        ""
    };

    let line = Line::from(vec![
        Span::styled(
            " ✦ SINGAL ",
            Style::default()
                .fg(BG_BODY)
                .bg(PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" E2EE Relay TUI  ", Style::default().fg(TEXT_DIM)),
        Span::styled(dot, Style::default().fg(dot_color).add_modifier(Modifier::BOLD)),
        Span::styled(format!("  │  {}  │  ", user_str), Style::default().fg(TEXT)),
        Span::styled(&st.store.server_url, Style::default().fg(TEXT_DIM)),
        Span::styled(scan_badge, Style::default().fg(WARNING)),
    ]);
    f.render_widget(
        Paragraph::new(line).style(Style::default().bg(BG_SURFACE)),
        area,
    );
}

fn render_workspace(f: &mut Frame, app: &mut TuiApp, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(30)])
        .split(area);

    let sidebar_border = if app.focus == FocusArea::Sidebar {
        PRIMARY
    } else {
        BORDER_DIM
    };

    let items: Vec<ListItem> = {
        let st = app.shared.lock().unwrap();
        let now = now_ms();
        st.store
            .peers
            .iter()
            .map(|chat_id| {
                let unread = *st.store.unreads.get(chat_id).unwrap_or(&0);
                let title = st.short_name(chat_id);
                let is_grp = is_group(chat_id);
                let online = !is_grp
                    && st
                        .presence
                        .get(chat_id)
                        .map(|p| p.online && now - p.last_seen < 25_000)
                        .unwrap_or(false);
                let typing = st
                    .typing
                    .get(chat_id)
                    .map(|m| m.values().any(|&exp| exp > now))
                    .unwrap_or(false);

                let preview = if typing {
                    "typing...".to_string()
                } else {
                    st.store
                        .messages
                        .get(chat_id)
                        .and_then(|v| v.last())
                        .map(|m| {
                            if m.has_img && m.text.is_empty() {
                                "[Photo]".to_string()
                            } else {
                                m.text.chars().take(24).collect()
                            }
                        })
                        .unwrap_or_else(|| "No messages".to_string())
                };

                let mut row1 = vec![Span::styled(
                    if online { "● " } else { "  " },
                    Style::default().fg(SUCCESS),
                )];
                row1.push(Span::styled(
                    title,
                    Style::default()
                        .fg(if is_grp { SUCCESS } else { TEXT })
                        .add_modifier(Modifier::BOLD),
                ));
                if unread > 0 {
                    row1.push(Span::styled(
                        format!(" [{}]", unread),
                        Style::default()
                            .fg(BG_BODY)
                            .bg(PRIMARY)
                            .add_modifier(Modifier::BOLD),
                    ));
                }

                let row2 = Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        preview,
                        Style::default().fg(if typing { PRIMARY } else { TEXT_DIM }),
                    ),
                ]);

                ListItem::new(vec![Line::from(row1), row2])
            })
            .collect()
    };

    let sidebar_block = Block::default()
        .title(" Chats (Ctrl+N / Ctrl+G) ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(sidebar_border))
        .style(Style::default().bg(BG_SURFACE));

    let list = List::new(items)
        .block(sidebar_block)
        .highlight_style(Style::default().bg(BG_ELEVATED))
        .highlight_symbol("▸");

    f.render_stateful_widget(list, cols[0], &mut app.sidebar_state);

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(cols[1]);

    let (header_title, header_sub) = {
        let st = app.shared.lock().unwrap();
        let now = now_ms();
        if let Some(ref peer) = app.active_chat {
            let title = st.display_name(peer);
            let typing = st
                .typing
                .get(peer)
                .map(|m| m.values().any(|&exp| exp > now))
                .unwrap_or(false);
            let sub = if typing {
                "typing...".to_string()
            } else if is_group(peer) {
                let count = st
                    .store
                    .groups
                    .get(peer)
                    .map(|g| g.members.len())
                    .unwrap_or(0);
                format!("{count} members • End-to-end SenderKey encrypted")
            } else if st
                .presence
                .get(peer)
                .map(|p| p.online && now - p.last_seen < 25_000)
                .unwrap_or(false)
            {
                "● Online • End-to-end Double Ratchet encrypted".to_string()
            } else {
                "Offline • End-to-end Double Ratchet encrypted".to_string()
            };
            (title, sub)
        } else {
            (
                "Welcome to Singal".to_string(),
                "Press Ctrl+N to start a private chat, Ctrl+G for a group, or Ctrl+S to switch servers"
                    .to_string(),
            )
        }
    };

    let header_p = Paragraph::new(vec![
        Line::from(Span::styled(
            header_title,
            Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(header_sub, Style::default().fg(TEXT_DIM))),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(BORDER_DIM))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(header_p, right[0]);

    let msg_lines: Vec<Line> = {
        let st = app.shared.lock().unwrap();
        if let Some(ref peer) = app.active_chat {
            let msgs = st.store.messages.get(peer).cloned().unwrap_or_default();
            if msgs.is_empty() {
                vec![
                    Line::from(""),
                    Line::from(Span::styled(
                        "  No messages yet. Type below and press Enter to send an E2EE message.",
                        Style::default().fg(TEXT_DIM),
                    )),
                ]
            } else {
                let mut lines = Vec::new();
                for m in msgs {
                    let sender_label = if m.is_me {
                        "You".to_string()
                    } else {
                        st.short_name(&m.who)
                    };
                    let (badge, badge_color) = if !m.is_me {
                        ("", TEXT_DIM)
                    } else {
                        match m.status.as_str() {
                            "read" => (" ✓✓", PRIMARY),
                            "delivered" => (" ✓", SUCCESS),
                            "failed" => (" ✕ FAILED", DANGER),
                            _ => (" ◌", WARNING),
                        }
                    };

                    lines.push(Line::from(vec![
                        Span::styled(
                            format!(" {} ", sender_label),
                            Style::default()
                                .fg(if m.is_me { PRIMARY } else { SUCCESS })
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(format_hhmm(m.ts), Style::default().fg(TEXT_DIM)),
                        Span::styled(badge, Style::default().fg(badge_color)),
                    ]));

                    let body_txt = if m.has_img && m.text.is_empty() {
                        "[Encrypted Photo Attachment]".to_string()
                    } else if m.has_img {
                        format!("{} [Encrypted Photo]", m.text)
                    } else {
                        m.text
                    };

                    for text_line in body_txt.lines() {
                        lines.push(Line::from(vec![
                            Span::raw("   "),
                            Span::styled(text_line.to_string(), Style::default().fg(TEXT)),
                        ]));
                    }
                    lines.push(Line::from(""));
                }
                lines
            }
        } else {
            vec![
                Line::from(""),
                Line::from(Span::styled(
                    "  Select a conversation on the left or press Ctrl+N to message someone.",
                    Style::default().fg(TEXT_DIM),
                )),
            ]
        }
    };

    let feed_height = right[1].height.saturating_sub(2) as usize;
    let total_lines = msg_lines.len();
    let max_scroll = total_lines.saturating_sub(feed_height) as u16;
    let scroll_y = max_scroll.saturating_sub(app.chat_scroll_offset);

    let feed = Paragraph::new(msg_lines)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(BORDER_DIM))
                .style(Style::default().bg(BG_BODY)),
        );
    f.render_widget(feed, right[1]);

    let comp_border = if app.focus == FocusArea::Composer {
        PRIMARY
    } else {
        BORDER_DIM
    };
    let composer_text = if app.composer_buf.is_empty() && app.focus != FocusArea::Composer {
        Span::styled(
            "Press Tab to focus composer, Enter to send...",
            Style::default().fg(TEXT_DIM),
        )
    } else {
        Span::styled(format!("{}▏", app.composer_buf), Style::default().fg(TEXT))
    };
    let composer = Paragraph::new(Line::from(composer_text)).block(
        Block::default()
            .title(" Message ")
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(comp_border))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(composer, right[2]);
}

fn render_bottom_bar(f: &mut Frame, _app: &TuiApp, area: Rect) {
    let hints = Line::from(vec![
        Span::styled(" Tab", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Focus  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+N", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Chat  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+G", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Group  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+K", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Keys  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+P", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Profile  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+D", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Devices  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+L", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Logs  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+S", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Span::styled(" Servers  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+O", Style::default().fg(WARNING).add_modifier(Modifier::BOLD)),
        Span::styled(" Account  ", Style::default().fg(TEXT_DIM)),
        Span::styled("Ctrl+Q", Style::default().fg(DANGER).add_modifier(Modifier::BOLD)),
        Span::styled(" Quit", Style::default().fg(TEXT_DIM)),
    ]);
    f.render_widget(
        Paragraph::new(hints).style(Style::default().bg(BG_SURFACE)),
        area,
    );
}

fn centered_rect(percent_x: u16, height: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(height),
            Constraint::Fill(1),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

fn render_modal(f: &mut Frame, app: &TuiApp, area: Rect) {
    match &app.modal {
        Modal::None => {}
        Modal::Login => {
            let box_rect = centered_rect(58, 11, area);
            f.render_widget(Clear, box_rect);
            let server_url = app.shared.lock().unwrap().store.server_url.clone();
            let text = vec![
                Line::from(Span::styled(
                    "Sign in or create a local P-256 identity:",
                    Style::default().fg(TEXT),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" Username: ", Style::default().fg(PRIMARY)),
                    Span::styled(format!("{}▏", app.input_buf), Style::default().fg(TEXT)),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    format!(" Relay: {server_url}  (Ctrl+S to switch/scan)"),
                    Style::default().fg(TEXT_DIM),
                )),
                Line::from(Span::styled(
                    " Enter: Continue   │   Ctrl+L: Link Existing Account",
                    Style::default().fg(SUCCESS),
                )),
            ];
            let p = Paragraph::new(text).block(
                Block::default()
                    .title(" Singal Login ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(PRIMARY))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::Logout { selected } => {
            let box_rect = centered_rect(54, 14, area);
            f.render_widget(Clear, box_rect);
            let (cur_user, mut accounts) = {
                let st = app.shared.lock().unwrap();
                (
                    st.store.active_user.clone().unwrap_or_default(),
                    st.store.accounts.keys().cloned().collect::<Vec<String>>(),
                )
            };
            accounts.sort();

            let mut lines = vec![
                Line::from(Span::styled(
                    format!("Signed in as @{cur_user}"),
                    Style::default().fg(TEXT_DIM),
                )),
                Line::from(""),
            ];

            let is_sel0 = *selected == 0;
            lines.push(Line::from(Span::styled(
                format!("{} Sign Out (go to Login / New Account)", if is_sel0 { "▸" } else { " " }),
                Style::default()
                    .fg(DANGER)
                    .bg(if is_sel0 { BG_ELEVATED } else { BG_SURFACE })
                    .add_modifier(Modifier::BOLD),
            )));

            if !accounts.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    " Quick-Switch Saved Local Account:",
                    Style::default().fg(PRIMARY),
                )));
                for (i, acc_name) in accounts.iter().enumerate() {
                    let is_sel = *selected == i + 1;
                    let badge = if acc_name == &cur_user { " (current)" } else { "" };
                    lines.push(Line::from(Span::styled(
                        format!("{} @{}{}", if is_sel { "▸" } else { " " }, acc_name, badge),
                        Style::default()
                            .fg(if acc_name == &cur_user { SUCCESS } else { TEXT })
                            .bg(if is_sel { BG_ELEVATED } else { BG_SURFACE }),
                    )));
                }
            }

            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Enter: Confirm  │  Esc: Cancel",
                Style::default().fg(TEXT_DIM),
            )));

            let p = Paragraph::new(lines).block(
                Block::default()
                    .title(" Account & Session ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(WARNING))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::LinkAccount {
            link_url,
            target_user,
            ..
        } => {
            let box_rect = centered_rect(68, 13, area);
            f.render_widget(Clear, box_rect);
            let text = vec![
                Line::from(Span::styled(
                    "1. Enter your existing username & press Enter to send a request:",
                    Style::default().fg(TEXT),
                )),
                Line::from(vec![
                    Span::styled(" Username: ", Style::default().fg(PRIMARY)),
                    Span::styled(format!("{}▏", target_user), Style::default().fg(TEXT)),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "2. Or paste this link URL into your signed-in device:",
                    Style::default().fg(TEXT_DIM),
                )),
                Line::from(Span::styled(link_url.as_str(), Style::default().fg(WARNING))),
                Line::from(""),
                Line::from(Span::styled(" Esc: Back to Login", Style::default().fg(TEXT_DIM))),
            ];
            let p = Paragraph::new(text)
                .wrap(Wrap { trim: false })
                .block(
                    Block::default()
                        .title(" Link Existing Account ")
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(PRIMARY))
                        .style(Style::default().bg(BG_SURFACE)),
                );
            f.render_widget(p, box_rect);
        }
        Modal::NewChat => {
            let box_rect = centered_rect(50, 8, area);
            f.render_widget(Clear, box_rect);
            let text = vec![
                Line::from("Enter peer username:"),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" @", Style::default().fg(PRIMARY)),
                    Span::styled(format!("{}▏", app.input_buf), Style::default().fg(TEXT)),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " Enter: Open Chat  │  Esc: Cancel",
                    Style::default().fg(TEXT_DIM),
                )),
            ];
            let p = Paragraph::new(text).block(
                Block::default()
                    .title(" New Private Chat ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(PRIMARY))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::NewGroup {
            step,
            name,
            members,
        } => {
            let box_rect = centered_rect(56, 10, area);
            f.render_widget(Clear, box_rect);
            let text = vec![
                Line::from(vec![
                    Span::styled(" Group Name: ", Style::default().fg(PRIMARY)),
                    Span::styled(
                        if *step == 0 {
                            format!("{name}▏")
                        } else {
                            name.clone()
                        },
                        Style::default().fg(TEXT),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" Members (comma-separated): ", Style::default().fg(PRIMARY)),
                    Span::styled(
                        if *step == 1 {
                            format!("{members}▏")
                        } else {
                            members.clone()
                        },
                        Style::default().fg(TEXT),
                    ),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " Enter: Next / Create  │  Esc: Cancel",
                    Style::default().fg(TEXT_DIM),
                )),
            ];
            let p = Paragraph::new(text).block(
                Block::default()
                    .title(" New Encrypted Group ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(SUCCESS))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::SafetyNumber => {
            let box_rect = centered_rect(56, 13, area);
            f.render_widget(Clear, box_rect);
            let lines = {
                let st = app.shared.lock().unwrap();
                let me = st.store.active_user.clone().unwrap_or_default();
                if let Some(peer) = app.active_chat.as_deref().filter(|p| !is_group(p)) {
                    if let Some((digits, my_fp, peer_fp)) = st
                        .store
                        .accounts
                        .get(&me)
                        .and_then(|a| a.safety_number(peer))
                    {
                        let mut l = vec![
                            Line::from(Span::styled(
                                format!("60-Digit Safety Number with @{peer}:"),
                                Style::default().fg(TEXT),
                            )),
                            Line::from(""),
                        ];
                        for row in digits.lines() {
                            l.push(Line::from(Span::styled(
                                format!("      {row}"),
                                Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD),
                            )));
                        }
                        l.push(Line::from(""));
                        l.push(Line::from(Span::styled(
                            format!(" You: {my_fp}   │   @{peer}: {peer_fp}"),
                            Style::default().fg(TEXT_DIM),
                        )));
                        l
                    } else {
                        vec![Line::from("Send a message first to exchange Identity Keys.")]
                    }
                } else {
                    vec![Line::from("Select a 1-to-1 chat to inspect its Safety Number.")]
                }
            };
            let p = Paragraph::new(lines).block(
                Block::default()
                    .title(" Verify Security Key (Esc to close) ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(SUCCESS))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::EditProfile { step, name, bio } => {
            let box_rect = centered_rect(54, 10, area);
            f.render_widget(Clear, box_rect);
            let text = vec![
                Line::from(vec![
                    Span::styled(" Display Name: ", Style::default().fg(PRIMARY)),
                    Span::styled(
                        if *step == 0 {
                            format!("{name}▏")
                        } else {
                            name.clone()
                        },
                        Style::default().fg(TEXT),
                    ),
                ]),
                Line::from(""),
                Line::from(vec![
                    Span::styled(" Short Bio:    ", Style::default().fg(PRIMARY)),
                    Span::styled(
                        if *step == 1 {
                            format!("{bio}▏")
                        } else {
                            bio.clone()
                        },
                        Style::default().fg(TEXT),
                    ),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " Enter: Next / Save (E2EE synced)  │  Esc: Cancel",
                    Style::default().fg(TEXT_DIM),
                )),
            ];
            let p = Paragraph::new(text).block(
                Block::default()
                    .title(" Edit Profile ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(PRIMARY))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::Devices { link_input } => {
            let box_rect = centered_rect(64, 16, area);
            f.render_widget(Clear, box_rect);
            let (devices, pending) = {
                let st = app.shared.lock().unwrap();
                (st.active_devices.clone(), st.pending_links.clone())
            };
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(" Paste #link=... URL: ", Style::default().fg(PRIMARY)),
                    Span::styled(format!("{}▏", link_input), Style::default().fg(TEXT)),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " Signed-in Devices:",
                    Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD),
                )),
            ];
            for d in devices {
                lines.push(Line::from(format!(
                    "  • {} ({}) — last seen {}",
                    d.name,
                    d.device_id,
                    format_hhmm(d.last_seen)
                )));
            }
            if !pending.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!(
                        " Pending Link: {} (Press Enter with empty box to approve)",
                        pending[0].device_name
                    ),
                    Style::default().fg(WARNING),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Enter: Approve Link  │  Esc: Close",
                Style::default().fg(TEXT_DIM),
            )));
            let p = Paragraph::new(lines).block(
                Block::default()
                    .title(" Linked Devices ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(PRIMARY))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::ServerMenu {
            selected,
            adding,
            add_step,
            new_url,
            new_name,
        } => {
            let box_rect = centered_rect(68, 18, area);
            f.render_widget(Clear, box_rect);

            let (servers, active_url, scanning) = {
                let st = app.shared.lock().unwrap();
                (
                    st.store.servers.clone(),
                    st.store.server_url.clone(),
                    st.scanning_lan,
                )
            };

            let mut lines = Vec::new();
            if *adding {
                lines.push(Line::from(Span::styled(
                    "Add a new Singal Relay Server:",
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled(" Server URL: ", Style::default().fg(PRIMARY)),
                    Span::styled(
                        if *add_step == 0 {
                            format!("{new_url}▏")
                        } else {
                            new_url.clone()
                        },
                        Style::default().fg(TEXT),
                    ),
                ]));
                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled(" Label (opt): ", Style::default().fg(PRIMARY)),
                    Span::styled(
                        if *add_step == 1 {
                            format!("{new_name}▏")
                        } else {
                            new_name.clone()
                        },
                        Style::default().fg(TEXT),
                    ),
                ]));
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    " Enter: Next / Save  │  Esc: Back to Server List",
                    Style::default().fg(TEXT_DIM),
                )));
            } else {
                lines.push(Line::from(vec![
                    Span::styled("Select Relay Server  ", Style::default().fg(TEXT)),
                    if scanning {
                        Span::styled("[Scanning LAN :9000...]", Style::default().fg(WARNING))
                    } else {
                        Span::styled("[LAN Port 9000 Auto-Detect Ready]", Style::default().fg(SUCCESS))
                    },
                ]));
                lines.push(Line::from(""));

                for (idx, srv) in servers.iter().enumerate() {
                    let is_sel = idx == *selected;
                    let is_cur = srv.url == active_url;
                    let cursor = if is_sel { "▸ " } else { "  " };
                    let badge = if is_cur { " [ACTIVE]" } else { "" };
                    let lan_tag = if srv.auto_discovered { " (LAN)" } else { "" };

                    let row_bg = if is_sel { BG_ELEVATED } else { BG_SURFACE };
                    lines.push(Line::from(vec![
                        Span::styled(
                            cursor,
                            Style::default()
                                .fg(PRIMARY)
                                .bg(row_bg)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("{}{}", srv.name, lan_tag),
                            Style::default()
                                .fg(if is_cur { SUCCESS } else { TEXT })
                                .bg(row_bg)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(" — {}{}", srv.url, badge),
                            Style::default().fg(TEXT_DIM).bg(row_bg),
                        ),
                    ]));
                }

                lines.push(Line::from(""));
                lines.push(Line::from(vec![
                    Span::styled(" Enter", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
                    Span::styled(" Connect  │  ", Style::default().fg(TEXT_DIM)),
                    Span::styled("a", Style::default().fg(SUCCESS).add_modifier(Modifier::BOLD)),
                    Span::styled(" Add  │  ", Style::default().fg(TEXT_DIM)),
                    Span::styled("d", Style::default().fg(DANGER).add_modifier(Modifier::BOLD)),
                    Span::styled(" Delete  │  ", Style::default().fg(TEXT_DIM)),
                    Span::styled("r", Style::default().fg(WARNING).add_modifier(Modifier::BOLD)),
                    Span::styled(" Scan LAN  │  ", Style::default().fg(TEXT_DIM)),
                    Span::styled("Esc", Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
                    Span::styled(" Close", Style::default().fg(TEXT_DIM)),
                ]));
            }

            let p = Paragraph::new(lines).block(
                Block::default()
                    .title(" Relay Servers ")
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(PRIMARY))
                    .style(Style::default().bg(BG_SURFACE)),
            );
            f.render_widget(p, box_rect);
        }
        Modal::Logs => {
            let box_rect = centered_rect(76, 18, area);
            f.render_widget(Clear, box_rect);
            let logs = app.shared.lock().unwrap().logs.clone();
            let lines: Vec<Line> = logs
                .iter()
                .rev()
                .take(15)
                .rev()
                .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(TEXT_DIM))))
                .collect();
            let p = Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(
                    Block::default()
                        .title(" Protocol & Crypto Logs (Esc to close) ")
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .border_style(Style::default().fg(PRIMARY))
                        .style(Style::default().bg(BG_SURFACE)),
                );
            f.render_widget(p, box_rect);
        }
    }
}

// ============================================================================
// ENTRYPOINT
// ============================================================================

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = ClientStore::load();
    let initial_user = store.active_user.clone();

    let shared = Arc::new(Mutex::new(SharedState {
        store,
        connected: false,
        scanning_lan: false,
        logs: vec!["Singal TUI initialized.".to_string()],
        toast: None,
        presence: HashMap::new(),
        typing: HashMap::new(),
        pending_links: Vec::new(),
        active_devices: Vec::new(),
        profile_sent_to: HashSet::new(),
    }));

    // Auto-discover any Singal servers on the local subnet (port 9000) in background
    scan_lan_servers_async(Arc::clone(&shared), false);

    if let Some(u) = initial_user {
        let s = Arc::clone(&shared);
        thread::spawn(move || {
            let _ = sync_bundle(&s, &u);
        });
    }

    let should_quit = Arc::new(AtomicBool::new(false));
    let mut app = TuiApp::new(Arc::clone(&shared), Arc::clone(&should_quit));

    let poll_shared = Arc::clone(&shared);
    let poll_quit = Arc::clone(&should_quit);
    let active_chat_shared = Arc::new(Mutex::new(app.active_chat.clone()));
    let active_chat_poller = Arc::clone(&active_chat_shared);

    thread::spawn(move || {
        while !poll_quit.load(Ordering::Relaxed) {
            let user = poll_shared.lock().unwrap().store.active_user.clone();
            if let Some(u) = user {
                let cur_chat = active_chat_poller.lock().unwrap().clone();
                poll_once(&poll_shared, &u, cur_chat);
            }
            thread::sleep(Duration::from_millis(350));
        }
    });

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    while !should_quit.load(Ordering::Relaxed) {
        *active_chat_shared.lock().unwrap() = app.active_chat.clone();
        terminal.draw(|f| render_ui(f, &mut app))?;

        if event::poll(Duration::from_millis(80))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key.code, key.modifiers);
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    Ok(())
}
