//! What the operator can change while the server runs, kept in settings.json.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

/// A person with a personal access code
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Person {
    pub name: String,
    pub code_hash: String,
    #[serde(default)]
    pub expires: u64,
    #[serde(default)]
    pub off: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub server_name: String,
    /// When true only the people of the list come in
    pub code_required: bool,
    pub people: Vec<Person>,

    pub max_connections: u64,
    pub max_connections_ip: u64,
    pub max_users: u64,
    /// New identities that one address may register in a day
    pub new_users_ip_day: u64,
    /// Chats through the server at the same time
    pub pipes_max: u64,
    /// Calls in a minute from one address, and polls (which cost nearly nothing)
    pub rate_ip: u64,
    pub rate_ip_polls: u64,

    /// MB in a day for one chat and for one address: above, big pieces go slowly; texts are never slowed
    pub chat_mb_day: u64,
    pub ip_mb_day: u64,
    /// GB out in a month for the whole server: above, big pieces go slowly for everybody
    pub month_gb: u64,

    pub mailbox_total_mb: u64,
    pub mailbox_days: u64,
    /// Memory for the chats that pass now
    pub pipes_ram_mb: u64,

    /// Seconds a poll may wait for news; 0 = the apps ask again and rest between one question and the other (better for phones)
    pub pipe_wait_max: u64,
    /// The same, only for apps that ask for it while two people are writing
    pub pipe_wait_talk: u64,

    /// Seconds that addresses and times are kept, 0 = never written
    pub retention: u64,
    /// Public key (P-256 point, base64) that closes the list of addresses, and the private one, closed with the password
    pub audit_key: String,
    pub audit_key_wrapped: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            server_name: "SCPT Link relay".into(),
            code_required: false,
            people: Vec::new(),
            max_connections: 60_000,
            max_connections_ip: 300,
            max_users: 200_000,
            new_users_ip_day: 50,
            pipes_max: 20_000,
            rate_ip: 600,
            rate_ip_polls: 6_000,
            chat_mb_day: 300,
            ip_mb_day: 500,
            month_gb: 9_000,
            mailbox_total_mb: 2_048,
            mailbox_days: 30,
            pipes_ram_mb: 256,
            pipe_wait_max: 0,
            pipe_wait_talk: 8,
            retention: 0,
            audit_key: String::new(),
            audit_key_wrapped: String::new(),
        }
    }
}

impl Settings {
    /// Why these settings cannot be used, or nothing
    pub fn problem(&self) -> Option<&'static str> {
        if self.server_name.chars().count() > 60 || self.server_name.chars().any(char::is_control) {
            return Some("the name is too long");
        }
        if self.pipe_wait_max > 25 || self.pipe_wait_talk > 25 {
            return Some("a poll waits at most 25 seconds");
        }
        if !(1..=30).contains(&self.mailbox_days) {
            return Some("letters are kept from 1 to 30 days");
        }
        if self.retention > 90 * 86_400 {
            return Some("addresses are kept at most 90 days");
        }
        if self.retention > 0 && self.audit_key.is_empty() {
            return Some("choose the password of the addresses first");
        }
        if !self.audit_key.is_empty() && crate::audit::parse_key(&self.audit_key).is_none() {
            return Some("the key of the addresses is not valid");
        }
        if self.audit_key_wrapped.len() > 4_096 || self.people.len() > 5_000 {
            return Some("too long");
        }
        if self.max_connections == 0
            || self.max_connections_ip == 0
            || self.rate_ip == 0
            || self.rate_ip_polls == 0
            || self.pipes_ram_mb == 0
        {
            return Some("a limit of zero would close the server");
        }
        None
    }
}

pub struct SettingsStore {
    file: PathBuf,
    now: RwLock<Arc<Settings>>,
    writing: Mutex<()>,
}

impl SettingsStore {
    pub fn open(file: PathBuf) -> Result<SettingsStore, String> {
        let s = match std::fs::read(&file) {
            Ok(text) => serde_json::from_slice::<Settings>(&text)
                .map_err(|e| format!("{}: {e}", file.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        if let Some(why) = s.problem() {
            return Err(format!("{}: {why}", file.display()));
        }
        Ok(SettingsStore {
            file,
            now: RwLock::new(Arc::new(s)),
            writing: Mutex::new(()),
        })
    }

    pub fn get(&self) -> Arc<Settings> {
        self.now
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Changes the settings, on the disk first
    pub fn change(
        &self,
        how: impl FnOnce(&mut Settings) -> Result<(), String>,
    ) -> Result<Arc<Settings>, String> {
        let _one = crate::util::lock(&self.writing);
        let mut s = (*self.get()).clone();
        how(&mut s)?;
        if let Some(why) = s.problem() {
            return Err(why.into());
        }
        let text = serde_json::to_vec_pretty(&s).map_err(|e| e.to_string())?;
        crate::crypto::write_private(&self.file, &text)
            .map_err(|e| format!("cannot save the settings: {e}"))?;
        let s = Arc::new(s);
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = s.clone();
        Ok(s)
    }
}
