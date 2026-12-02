use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::{
    ecdh::diffie_hellman,
    ecdsa::{
        signature::{Signer, Verifier},
        Signature, SigningKey, VerifyingKey,
    },
    elliptic_curve::sec1::ToEncodedPoint,
    PublicKey, SecretKey,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

type HmacSha256 = Hmac<Sha256>;

pub fn b64_enc(data: &[u8]) -> String {
    B64.encode(data)
}

pub fn b64_dec(s: &str) -> Result<Vec<u8>, String> {
    B64.decode(s).map_err(|e| format!("base64 decode error: {e}"))
}

pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

pub fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

// ============================================================================
// KEY GENERATION & PRIMITIVES (WebCrypto P-256 Compatible)
// ============================================================================

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct StoredKeyPair {
    pub pub_b64: String,
    pub priv_b64: String, // 32-byte raw P-256 scalar
}

impl StoredKeyPair {
    pub fn generate() -> Self {
        let sk = SecretKey::random(&mut rand::thread_rng());
        let pk = sk.public_key();
        let pub_bytes = pk.to_encoded_point(false); // 65-byte uncompressed SEC1 (matches WebCrypto 'raw')
        let priv_bytes = sk.to_bytes();
        Self {
            pub_b64: b64_enc(pub_bytes.as_bytes()),
            priv_b64: b64_enc(&priv_bytes),
        }
    }

    pub fn secret_key(&self) -> Result<SecretKey, String> {
        let bytes = b64_dec(&self.priv_b64)?;
        SecretKey::from_slice(&bytes).map_err(|e| format!("invalid P-256 secret key: {e}"))
    }

    pub fn signing_key(&self) -> Result<SigningKey, String> {
        let bytes = b64_dec(&self.priv_b64)?;
        SigningKey::from_slice(&bytes).map_err(|e| format!("invalid P-256 signing key: {e}"))
    }
}

pub fn parse_pub_key(pub_b64: &str) -> Result<PublicKey, String> {
    let bytes = b64_dec(pub_b64)?;
    PublicKey::from_sec1_bytes(&bytes).map_err(|e| format!("invalid P-256 public key: {e}"))
}

pub fn ecdh(priv_kp: &StoredKeyPair, peer_pub_b64: &str) -> Result<[u8; 32], String> {
    let sk = priv_kp.secret_key()?;
    let pk = parse_pub_key(peer_pub_b64)?;
    let shared = diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(out)
}

pub fn ecdsa_sign(priv_kp: &StoredKeyPair, msg: &[u8]) -> Result<String, String> {
    let sk = priv_kp.signing_key()?;
    let sig: Signature = sk.sign(msg);
    Ok(b64_enc(&sig.to_bytes())) // IEEE-P1363 64-byte raw format (matches WebCrypto)
}

pub fn ecdsa_verify(pub_b64: &str, sig_b64: &str, msg: &[u8]) -> bool {
    let Ok(pub_bytes) = b64_dec(pub_b64) else {
        return false;
    };
    let Ok(sig_bytes) = b64_dec(sig_b64) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&pub_bytes) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return false;
    };
    vk.verify(msg, &sig).is_ok()
}

pub fn kdf_rk(rk: &[u8], dh_out: &[u8], info: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut okm = [0u8; 64];
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|_| "HKDF expand failed".to_string())?;
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm[0..32]);
    new_ck.copy_from_slice(&okm[32..64]);
    Ok((new_rk, new_ck))
}

pub fn kdf_ck(ck: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let mut mac1 = <HmacSha256 as Mac>::new_from_slice(ck).map_err(|_| "HMAC key err")?;
    mac1.update(&[1]);
    let mk_bytes = mac1.finalize().into_bytes();

    let mut mac2 = <HmacSha256 as Mac>::new_from_slice(ck).map_err(|_| "HMAC key err")?;
    mac2.update(&[2]);
    let ck_bytes = mac2.finalize().into_bytes();

    let mut mk = [0u8; 32];
    let mut next_ck = [0u8; 32];
    mk.copy_from_slice(&mk_bytes);
    next_ck.copy_from_slice(&ck_bytes);
    Ok((mk, next_ck))
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CipherBlob {
    pub iv: String,
    pub ct: String,
}

pub fn aes_encrypt(mk: &[u8; 32], obj: &Value, aad: &str) -> Result<CipherBlob, String> {
    let iv_bytes = rand_bytes::<12>();
    let cipher = Aes256Gcm::new_from_slice(mk).map_err(|_| "AES key error")?;
    let plaintext = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
    let nonce = Nonce::from(iv_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "AES-GCM encrypt failed".to_string())?;
    Ok(CipherBlob {
        iv: b64_enc(&iv_bytes),
        ct: b64_enc(&ct),
    })
}

pub fn aes_decrypt(mk: &[u8; 32], iv_b64: &str, ct_b64: &str, aad: &str) -> Result<Value, String> {
    let iv_bytes = b64_dec(iv_b64)?;
    let iv_arr: [u8; 12] = iv_bytes
        .try_into()
        .map_err(|_| "Invalid IV length".to_string())?;
    let ct_bytes = b64_dec(ct_b64)?;
    let cipher = Aes256Gcm::new_from_slice(mk).map_err(|_| "AES key error")?;
    let nonce = Nonce::from(iv_arr);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "AES-GCM decryption failed".to_string())?;
    serde_json::from_slice(&pt).map_err(|e| format!("Decrypted JSON invalid: {e}"))
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SealedHeader {
    #[serde(rename = "ephPub")]
    pub eph_pub: String,
    pub iv: String,
    pub ct: String,
}

pub fn seal_header(recipient_ik_pub_b64: &str, header_obj: &Value) -> Result<SealedHeader, String> {
    let eph = StoredKeyPair::generate();
    let shared = ecdh(&eph, recipient_ik_pub_b64)?;
    let (seal_key, _) = kdf_rk(&[0u8; 32], &shared, "SealedSender")?;
    let blob = aes_encrypt(&seal_key, header_obj, &eph.pub_b64)?;
    Ok(SealedHeader {
        eph_pub: eph.pub_b64,
        iv: blob.iv,
        ct: blob.ct,
    })
}

pub fn unseal_header(my_ik: &StoredKeyPair, sealed: &SealedHeader) -> Result<Value, String> {
    let shared = ecdh(my_ik, &sealed.eph_pub)?;
    let (seal_key, _) = kdf_rk(&[0u8; 32], &shared, "SealedSender")?;
    aes_decrypt(&seal_key, &sealed.iv, &sealed.ct, &sealed.eph_pub)
}

// ============================================================================
// CRYPTO STATE (X3DH + DOUBLE RATCHET + SENDER KEYS)
// ============================================================================

#[derive(Serialize, Deserialize, Clone)]
pub struct X3dhHeader {
    #[serde(rename = "identityKey")]
    pub identity_key: String,
    #[serde(rename = "identitySigningKey")]
    pub identity_signing_key: String,
    #[serde(rename = "ephemeralKey")]
    pub ephemeral_key: String,
    #[serde(rename = "opkId")]
    pub opk_id: String,
    #[serde(rename = "senderProof")]
    pub sender_proof: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct RatchetSession {
    pub dhs: StoredKeyPair,
    pub dhr: Option<String>,
    pub rk_b64: String,
    pub cks_b64: Option<String>,
    pub ckr_b64: Option<String>,
    pub ns: u64,
    pub nr: u64,
    pub total_sent: u64,
    pub total_recv: u64,
    pub peer_ik_pub: String,
    pub x3dh: Option<X3dhHeader>,
    #[serde(default)]
    pub skipped: HashMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct MySenderKey {
    pub chain_id: String,
    pub iteration: u64,
    pub chain_key_b64: String,
    pub sig_kp: StoredKeyPair,
    #[serde(default)]
    pub distributed_to: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PeerSenderKey {
    pub chain_id: String,
    pub iteration: u64,
    pub chain_key_b64: String,
    pub sig_pub_b64: String,
    #[serde(default)]
    pub skipped: HashMap<u64, String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct GroupKeyStore {
    pub mine: Option<MySenderKey>,
    #[serde(default)]
    pub peers: HashMap<String, PeerSenderKey>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CryptoAccount {
    pub username: String,
    pub device_id: String,
    pub device_name: String,
    pub opk_counter: u64,
    pub ik: StoredKeyPair,
    pub sk: StoredKeyPair,
    pub spk: StoredKeyPair,
    pub opks: HashMap<String, StoredKeyPair>,
    #[serde(default)]
    pub trusted_keys: HashMap<String, String>,
    #[serde(default)]
    pub sessions: HashMap<String, RatchetSession>,
    #[serde(default)]
    pub sender_keys: HashMap<String, GroupKeyStore>,
}

impl CryptoAccount {
    pub fn generate(username: &str) -> Self {
        let mut acc = Self {
            username: username.to_string(),
            device_id: format!("dev_{}", rand_hex(8)),
            device_name: format!("Singal TUI ({})", std::env::consts::OS),
            opk_counter: 0,
            ik: StoredKeyPair::generate(),
            sk: StoredKeyPair::generate(),
            spk: StoredKeyPair::generate(),
            opks: HashMap::new(),
            trusted_keys: HashMap::new(),
            sessions: HashMap::new(),
            sender_keys: HashMap::new(),
        };
        acc.generate_opks(20);
        acc
    }

    pub fn generate_opks(&mut self, count: usize) -> Vec<Value> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let kp = StoredKeyPair::generate();
            let id = format!("opk_{}", self.opk_counter);
            self.opk_counter += 1;
            out.push(json!({ "id": id, "publicKey": kp.pub_b64 }));
            self.opks.insert(id, kp);
        }
        out
    }

    pub fn make_auth(&self, action: &str, ts_ms: i64) -> Result<Value, String> {
        let msg = format!("{}:{}:{}", action, self.username, ts_ms);
        let sig = ecdsa_sign(&self.sk, msg.as_bytes())?;
        Ok(json!({
            "ts": ts_ms,
            "sig": sig,
            "deviceId": self.device_id
        }))
    }

    pub fn signed_spk_sig(&self) -> Result<String, String> {
        let spk_bytes = b64_dec(&self.spk.pub_b64)?;
        ecdsa_sign(&self.sk, &spk_bytes)
    }

    pub fn safety_number(&self, peer: &str) -> Option<(String, String, String)> {
        let peer_ik = self
            .sessions
            .get(peer)
            .map(|s| s.peer_ik_pub.clone())
            .or_else(|| self.trusted_keys.get(peer).cloned())?;

        let mut pair = [self.ik.pub_b64.clone(), peer_ik.clone()];
        pair.sort();
        let combined = format!("{}|{}", pair[0], pair[1]);
        let hash = Sha256::digest(combined.as_bytes());

        let mut blocks = Vec::with_capacity(12);
        for i in (0..24).step_by(2) {
            let num = (((hash[i] as u32) << 8) | (hash[i + 1] as u32)) % 100_000;
            blocks.push(format!("{:05}", num));
        }

        let formatted = format!(
            "{}  {}  {}\n{}  {}  {}\n{}  {}  {}\n{}  {}  {}",
            blocks[0], blocks[1], blocks[2],
            blocks[3], blocks[4], blocks[5],
            blocks[6], blocks[7], blocks[8],
            blocks[9], blocks[10], blocks[11]
        );
        let my_fp = format!("{}…", &self.ik.pub_b64[..16.min(self.ik.pub_b64.len())]);
        let peer_fp = format!("{}…", &peer_ik[..16.min(peer_ik.len())]);
        Some((formatted, my_fp, peer_fp))
    }

    pub fn x3dh_out(&mut self, target: &str, bundle: &Value) -> Result<(), String> {
        let ik_b = bundle["identityKey"]
            .as_str()
            .ok_or("Missing peer identityKey")?;
        let sk_b = bundle["identitySigningKey"]
            .as_str()
            .ok_or("Missing peer identitySigningKey")?;
        let spk_b = bundle["signedPreKey"]["publicKey"]
            .as_str()
            .ok_or("Missing peer signedPreKey")?;
        let spk_sig = bundle["signedPreKey"]["signature"]
            .as_str()
            .ok_or("Missing peer signedPreKey signature")?;
        let opk_b = bundle["oneTimePreKey"]["publicKey"]
            .as_str()
            .ok_or("Missing peer oneTimePreKey")?;
        let opk_id = bundle["oneTimePreKey"]["id"]
            .as_str()
            .ok_or("Missing peer opkId")?;

        let spk_raw = b64_dec(spk_b)?;
        if !ecdsa_verify(sk_b, spk_sig, &spk_raw) {
            return Err("Invalid Signed PreKey signature from server!".to_string());
        }

        self.trusted_keys.insert(target.to_string(), ik_b.to_string());

        let ek_a = StoredKeyPair::generate();
        let mut dhs = Vec::with_capacity(128);
        dhs.extend_from_slice(&ecdh(&self.ik, spk_b)?);
        dhs.extend_from_slice(&ecdh(&ek_a, ik_b)?);
        dhs.extend_from_slice(&ecdh(&ek_a, spk_b)?);
        dhs.extend_from_slice(&ecdh(&ek_a, opk_b)?);

        let (sk, _) = kdf_rk(&[0u8; 32], &dhs, "SignalRK")?;
        let dhs_pair = StoredKeyPair::generate();
        let (rk, cks) = kdf_rk(&sk, &ecdh(&dhs_pair, spk_b)?, "SignalRK")?;

        let proof_msg = format!(
            "X3DH:{}:{}:{}:{}",
            self.username, target, self.ik.pub_b64, ek_a.pub_b64
        );
        let sender_proof = ecdsa_sign(&self.sk, proof_msg.as_bytes())?;

        self.sessions.insert(
            target.to_string(),
            RatchetSession {
                dhs: dhs_pair,
                dhr: Some(spk_b.to_string()),
                rk_b64: b64_enc(&rk),
                cks_b64: Some(b64_enc(&cks)),
                ckr_b64: None,
                ns: 0,
                nr: 0,
                total_sent: 0,
                total_recv: 0,
                peer_ik_pub: ik_b.to_string(),
                x3dh: Some(X3dhHeader {
                    identity_key: self.ik.pub_b64.clone(),
                    identity_signing_key: self.sk.pub_b64.clone(),
                    ephemeral_key: ek_a.pub_b64,
                    opk_id: opk_id.to_string(),
                    sender_proof,
                }),
                skipped: HashMap::new(),
            },
        );
        Ok(())
    }

    pub fn x3dh_in(
        &mut self,
        sender: &str,
        x3dh: &X3dhHeader,
        ratchet_pub: &str,
    ) -> Result<(), String> {
        let proof_msg = format!(
            "X3DH:{}:{}:{}:{}",
            sender, self.username, x3dh.identity_key, x3dh.ephemeral_key
        );
        if !ecdsa_verify(&x3dh.identity_signing_key, &x3dh.sender_proof, proof_msg.as_bytes()) {
            return Err(format!("Forged sender identity claimed for @{sender}!"));
        }

        self.trusted_keys
            .insert(sender.to_string(), x3dh.identity_key.clone());

        let opk_entry = self
            .opks
            .remove(&x3dh.opk_id)
            .ok_or_else(|| format!("Missing or already burned OPK ({})", x3dh.opk_id))?;

        let mut dhs = Vec::with_capacity(128);
        dhs.extend_from_slice(&ecdh(&self.spk, &x3dh.identity_key)?);
        dhs.extend_from_slice(&ecdh(&self.ik, &x3dh.ephemeral_key)?);
        dhs.extend_from_slice(&ecdh(&self.spk, &x3dh.ephemeral_key)?);
        dhs.extend_from_slice(&ecdh(&opk_entry, &x3dh.ephemeral_key)?);

        let (sk, _) = kdf_rk(&[0u8; 32], &dhs, "SignalRK")?;
        let (rk, ckr) = kdf_rk(&sk, &ecdh(&self.spk, ratchet_pub)?, "SignalRK")?;

        let prev_sent = self.sessions.get(sender).map(|s| s.total_sent).unwrap_or(0);
        let prev_recv = self.sessions.get(sender).map(|s| s.total_recv).unwrap_or(0);

        self.sessions.insert(
            sender.to_string(),
            RatchetSession {
                dhs: self.spk.clone(),
                dhr: Some(ratchet_pub.to_string()),
                rk_b64: b64_enc(&rk),
                cks_b64: None,
                ckr_b64: Some(b64_enc(&ckr)),
                ns: 0,
                nr: 0,
                total_sent: prev_sent,
                total_recv: prev_recv,
                peer_ik_pub: x3dh.identity_key.clone(),
                x3dh: None,
                skipped: HashMap::new(),
            },
        );
        Ok(())
    }

    pub fn encrypt_direct(
        &mut self,
        target: &str,
        body_obj: &Value,
        is_control: bool,
    ) -> Result<Value, String> {
        let s = self
            .sessions
            .get_mut(target)
            .ok_or_else(|| format!("No active session with @{target}"))?;

        if s.cks_b64.is_none() {
            let dhr = s.dhr.clone().ok_or("Missing peer ratchet key")?;
            s.dhs = StoredKeyPair::generate();
            let rk_bytes = b64_dec(&s.rk_b64)?;
            let (new_rk, new_cks) = kdf_rk(&rk_bytes, &ecdh(&s.dhs, &dhr)?, "SignalRK")?;
            s.rk_b64 = b64_enc(&new_rk);
            s.cks_b64 = Some(b64_enc(&new_cks));
            s.ns = 0;
        }

        let cks_bytes = b64_dec(s.cks_b64.as_ref().unwrap())?;
        let (mk, next_cks) = kdf_ck(&cks_bytes)?;
        s.cks_b64 = Some(b64_enc(&next_cks));

        let r_pub = s.dhs.pub_b64.clone();
        let msg_num = s.ns;
        s.ns += 1;
        if !is_control {
            s.total_sent += 1;
        }

        let header_val = json!({
            "from": self.username,
            "ratchetPub": r_pub,
            "n": msg_num,
            "x3dh": s.x3dh
        });
        let sealed_header = seal_header(&s.peer_ik_pub, &header_val)?;
        let encrypted = aes_encrypt(&mk, body_obj, &r_pub)?;

        Ok(json!({
            "sealedHeader": sealed_header,
            "encrypted": encrypted
        }))
    }

    pub fn decrypt_direct(&mut self, envelope: &Value) -> Result<(String, Value), String> {
        let sealed_val = envelope
            .get("sealedHeader")
            .ok_or("Missing sealedHeader")?;
        let sealed: SealedHeader =
            serde_json::from_value(sealed_val.clone()).map_err(|e| e.to_string())?;
        let enc_val = envelope.get("encrypted").ok_or("Missing encrypted blob")?;
        let enc: CipherBlob =
            serde_json::from_value(enc_val.clone()).map_err(|e| e.to_string())?;

        let h = unseal_header(&self.ik, &sealed)?;
        let sender = h["from"]
            .as_str()
            .ok_or("Missing sender in header")?
            .to_string();
        let ratchet_pub = h["ratchetPub"]
            .as_str()
            .ok_or("Missing ratchetPub")?
            .to_string();
        let n = h["n"].as_u64().ok_or("Missing message index n")?;

        if let Some(x3dh_val) = h.get("x3dh").filter(|v| !v.is_null()) {
            let x3dh: X3dhHeader =
                serde_json::from_value(x3dh_val.clone()).map_err(|e| e.to_string())?;
            let needs_init = match self.sessions.get(&sender) {
                None => true,
                Some(existing) => existing.peer_ik_pub != x3dh.identity_key,
            };
            if needs_init {
                self.x3dh_in(&sender, &x3dh, &ratchet_pub)?;
            }
        } else if !self.sessions.contains_key(&sender) {
            return Err(format!("Missing X3DH handshake from @{sender}"));
        }

        let s = self.sessions.get_mut(&sender).unwrap();
        s.x3dh = None;

        let skip_id = format!("{}:{}", ratchet_pub, n);
        let mk: [u8; 32] = if let Some(mk_b64) = s.skipped.remove(&skip_id) {
            let bytes = b64_dec(&mk_b64)?;
            bytes.try_into().map_err(|_| "Bad skipped key")?
        } else {
            if s.dhr.as_deref() != Some(ratchet_pub.as_str()) {
                s.dhr = Some(ratchet_pub.clone());
                let rk_bytes = b64_dec(&s.rk_b64)?;
                let (new_rk, new_ckr) =
                    kdf_rk(&rk_bytes, &ecdh(&s.dhs, &ratchet_pub)?, "SignalRK")?;
                s.rk_b64 = b64_enc(&new_rk);
                s.ckr_b64 = Some(b64_enc(&new_ckr));
                s.cks_b64 = None;
                s.nr = 0;
            }

            if n > s.nr {
                if s.nr + 50 < n {
                    return Err("Too many skipped messages".to_string());
                }
                while s.nr < n {
                    let ckr_bytes = b64_dec(s.ckr_b64.as_ref().ok_or("Missing CKr")?)?;
                    let (smk, next_ckr) = kdf_ck(&ckr_bytes)?;
                    s.ckr_b64 = Some(b64_enc(&next_ckr));
                    s.skipped
                        .insert(format!("{}:{}", ratchet_pub, s.nr), b64_enc(&smk));
                    s.nr += 1;
                }
            }

            let ckr_bytes = b64_dec(s.ckr_b64.as_ref().ok_or("Missing CKr")?)?;
            let (derived_mk, next_ckr) = kdf_ck(&ckr_bytes)?;
            s.ckr_b64 = Some(b64_enc(&next_ckr));
            s.nr += 1;
            derived_mk
        };

        let pt = aes_decrypt(&mk, &enc.iv, &enc.ct, &ratchet_pub)?;
        if pt["from"].as_str() != Some(sender.as_str()) {
            return Err("Sealed sender spoofing detected!".to_string());
        }
        if pt.get("control").is_none() {
            s.total_recv += 1;
        }
        Ok((sender, pt))
    }

    pub fn encrypt_group_packet(
        &mut self,
        group_id: &str,
        group_name: &str,
        epoch: u64,
        members: &[String],
        msg_id: &str,
        text: &str,
        ts: i64,
    ) -> Result<Value, String> {
        let store = self
            .sender_keys
            .get_mut(group_id)
            .and_then(|g| g.mine.as_mut())
            .ok_or("SenderKey not initialized for group")?;

        let ck_bytes = b64_dec(&store.chain_key_b64)?;
        let (mk, next_ck) = kdf_ck(&ck_bytes)?;
        store.chain_key_b64 = b64_enc(&next_ck);
        let iter = store.iteration;
        store.iteration += 1;

        let ad = format!("{}:{}:{}", group_id, store.chain_id, iter);
        let payload_obj = json!({
            "msgId": msg_id,
            "from": self.username,
            "text": text,
            "img": Value::Null,
            "ts": ts,
            "group": {
                "id": group_id,
                "name": group_name,
                "epoch": epoch,
                "members": members
            }
        });

        let encrypted = aes_encrypt(&mk, &payload_obj, &ad)?;
        let sig_msg = format!("{}:{}:{}", ad, encrypted.iv, encrypted.ct);
        let signature = ecdsa_sign(&store.sig_kp, sig_msg.as_bytes())?;

        Ok(json!({
            "groupId": group_id,
            "sender": self.username,
            "chainId": store.chain_id,
            "iteration": iter,
            "encrypted": encrypted,
            "signature": signature
        }))
    }

    pub fn decrypt_group_packet(&mut self, packet: &Value) -> Result<Value, String> {
        let group_id = packet["groupId"].as_str().ok_or("Missing groupId")?;
        let sender = packet["sender"].as_str().ok_or("Missing sender")?;
        let chain_id = packet["chainId"].as_str().ok_or("Missing chainId")?;
        let iteration = packet["iteration"].as_u64().ok_or("Missing iteration")?;
        let enc: CipherBlob = serde_json::from_value(packet["encrypted"].clone())
            .map_err(|e| format!("Bad group cipher: {e}"))?;
        let signature = packet["signature"].as_str().ok_or("Missing signature")?;

        let peer_sk = self
            .sender_keys
            .get_mut(group_id)
            .and_then(|g| g.peers.get_mut(sender))
            .ok_or_else(|| format!("Missing SenderKey from @{sender} for group"))?;

        if peer_sk.chain_id != chain_id {
            return Err(format!("ChainId mismatch from @{sender}"));
        }

        let ad = format!("{}:{}:{}", group_id, chain_id, iteration);
        let sig_msg = format!("{}:{}:{}", ad, enc.iv, enc.ct);
        if !ecdsa_verify(&peer_sk.sig_pub_b64, signature, sig_msg.as_bytes()) {
            return Err(format!("Invalid group signature from @{sender}!"));
        }

        let mk: [u8; 32] = if let Some(mk_b64) = peer_sk.skipped.remove(&iteration) {
            b64_dec(&mk_b64)?
                .try_into()
                .map_err(|_| "Bad skipped group key")?
        } else {
            if iteration < peer_sk.iteration {
                return Err(format!("Duplicate/expired group packet #{iteration}"));
            }
            if peer_sk.iteration + 100 < iteration {
                return Err("Too many skipped group messages".to_string());
            }
            let mut ck_buf = b64_dec(&peer_sk.chain_key_b64)?;
            while peer_sk.iteration < iteration {
                let (smk, next_ck) = kdf_ck(&ck_buf)?;
                ck_buf = next_ck.to_vec();
                peer_sk.skipped.insert(peer_sk.iteration, b64_enc(&smk));
                peer_sk.iteration += 1;
            }
            let (final_mk, final_ck) = kdf_ck(&ck_buf)?;
            peer_sk.chain_key_b64 = b64_enc(&final_ck);
            peer_sk.iteration += 1;
            final_mk
        };

        let pt = aes_decrypt(&mk, &enc.iv, &enc.ct, &ad)?;
        if pt["from"].as_str() != Some(sender) {
            return Err("Group sender spoofing detected!".to_string());
        }
        Ok(pt)
    }
}
