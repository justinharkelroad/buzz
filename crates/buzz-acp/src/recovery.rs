//! Private, atomic inbox journal. Replay uses the normal live authorization path.
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use nostr::Event;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::delivery::ReplyPhase;
use crate::relay::BuzzEvent;

const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_PENDING: usize = 2000;
const MAX_COMPLETED: usize = 12000;
const REPLAY_WINDOW: u64 = 3 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    channel_id: Uuid,
    event: Event,
    #[serde(default)]
    reply_phase: ReplyPhase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct State {
    version: u8,
    scope: String,
    cursor: u64,
    pending: BTreeMap<String, Pending>,
    completed: VecDeque<String>,
}

/// Scope includes the relay URL and agent identity. No keys or tokens are stored.
#[derive(Debug)]
pub(crate) struct RecoveryInbox {
    #[cfg(unix)]
    _lock: nix::fcntl::Flock<std::fs::File>,
    path: PathBuf,
    state: State,
    admitted: HashSet<String>,
}

impl RecoveryInbox {
    pub(crate) fn open(directory: &Path, relay: &str, principal: &str, now: u64) -> Result<Self> {
        let scope = hex::encode(Sha256::digest(format!("{relay}\n{principal}")));
        let private_directory = directory.join(&scope);
        fs::create_dir_all(&private_directory)
            .context("create private recovery inbox directory")?;
        if fs::symlink_metadata(&private_directory)?
            .file_type()
            .is_symlink()
        {
            bail!("recovery inbox directory must not be a symlink");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&private_directory, fs::Permissions::from_mode(0o700))?;
        }
        let path = private_directory.join("inbox.json");
        #[cfg(unix)]
        let lock = {
            use std::os::unix::fs::OpenOptionsExt;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path.with_extension("lock"))?;
            nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(
                |(_, error)| {
                    anyhow::anyhow!("recovery inbox already owned by another runner: {error}")
                },
            )?
        };
        let state = match fs::metadata(&path) {
            Ok(metadata) => {
                if metadata.len() > MAX_BYTES as u64 {
                    bail!("recovery inbox exceeds size limit");
                }
                let state: State = serde_json::from_slice(&fs::read(&path)?)
                    .context("read recovery inbox; preserve the file for operator recovery")?;
                if state.version != 1
                    || state.scope != scope
                    || state.pending.len() > MAX_PENDING
                    || state.completed.len() > MAX_COMPLETED
                {
                    bail!("invalid recovery inbox identity or bounds");
                }
                for (id, pending) in &state.pending {
                    if id != &pending.event.id.to_hex() || pending.event.verify().is_err() {
                        bail!("invalid stored recovery event");
                    }
                }
                state
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => State {
                version: 1,
                scope,
                cursor: now,
                pending: BTreeMap::new(),
                completed: VecDeque::new(),
            },
            Err(error) => return Err(error.into()),
        };
        let inbox = Self {
            #[cfg(unix)]
            _lock: lock,
            path,
            state,
            admitted: HashSet::new(),
        };
        inbox.persist(&inbox.state)?;
        Ok(inbox)
    }

    pub(crate) fn replay_since(&self, now: u64) -> u64 {
        self.state
            .cursor
            .min(now)
            .max(now.saturating_sub(REPLAY_WINDOW))
    }

    /// Pending messages are replayed oldest-first and rechecked against current membership.
    pub(crate) fn pending(&self) -> VecDeque<BuzzEvent> {
        let mut events: Vec<_> = self
            .state
            .pending
            .values()
            .map(|pending| BuzzEvent {
                channel_id: pending.channel_id,
                event: pending.event.clone(),
            })
            .collect();
        events.sort_by_key(|event| (event.event.created_at, event.event.id));
        events.into()
    }

    /// Persist before queueing. A disk failure must stop admission, never lose the request.
    pub(crate) fn accept(&mut self, request: &BuzzEvent, now: u64) -> Result<bool> {
        let id = request.event.id.to_hex();
        if self.admitted.contains(&id) || self.state.completed.contains(&id) {
            return Ok(false);
        }
        let mut next = self.state.clone();
        next.pending.entry(id.clone()).or_insert_with(|| Pending {
            channel_id: request.channel_id,
            event: request.event.clone(),
            reply_phase: ReplyPhase::Work,
        });
        if next.pending.len() > MAX_PENDING {
            bail!("recovery inbox full; pending requests preserved");
        }
        next.cursor = next.cursor.max(request.event.created_at.as_secs().min(now));
        self.persist(&next)?;
        self.state = next;
        self.admitted.insert(id);
        Ok(true)
    }

    /// Restore the publication stage without replacing the stored event.
    pub(crate) fn reply_phase(&self, id: &str) -> ReplyPhase {
        self.state
            .pending
            .get(id)
            .map_or(ReplyPhase::Work, |entry| entry.reply_phase)
    }

    /// Persist the next publication stage before retrying a delivered input.
    pub(crate) fn set_reply_phase(&mut self, id: &str, phase: ReplyPhase) -> Result<()> {
        let mut next = self.state.clone();
        let entry = next
            .pending
            .get_mut(id)
            .context("reply input missing from inbox")?;
        entry.reply_phase = phase;
        self.persist(&next)?;
        self.state = next;
        Ok(())
    }

    /// Retire only the requests included in a successfully completed turn.
    pub(crate) fn complete(&mut self, ids: &HashSet<String>) -> Result<()> {
        let mut next = self.state.clone();
        for id in ids {
            if next.pending.remove(id).is_some() {
                next.completed.push_back(id.clone());
            }
        }
        while next.completed.len() > MAX_COMPLETED {
            next.completed.pop_front();
        }
        self.persist(&next)?;
        self.state = next;
        for id in ids {
            self.admitted.remove(id);
        }
        Ok(())
    }

    fn persist(&self, state: &State) -> Result<()> {
        let bytes = serde_json::to_vec(state)?;
        if bytes.len() > MAX_BYTES {
            bail!("recovery inbox exceeds size limit; prior file preserved");
        }
        let temporary = self.path.with_extension(format!("{}.tmp", Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = (|| -> Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            #[cfg(unix)]
            if let Some(parent) = self.path.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result.context("save recovery inbox; request is not acknowledged")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::{EventBuilder, Keys, Kind, Timestamp};

    fn fixture() -> (PathBuf, BuzzEvent) {
        let dir = std::env::temp_dir().join(format!("buzz-inbox-test-{}", Uuid::new_v4()));
        let event = EventBuilder::new(Kind::TextNote, "Synthetic request")
            .custom_created_at(Timestamp::from(100))
            .sign_with_keys(&Keys::generate())
            .expect("test event");
        (
            dir,
            BuzzEvent {
                channel_id: Uuid::new_v4(),
                event,
            },
        )
    }

    #[test]
    fn restart_restores_pending_without_replaying_successful_work() {
        let (dir, request) = fixture();
        let mut inbox =
            RecoveryInbox::open(&dir, "https://relay.test", "agent", 100).expect("open");
        assert!(inbox.accept(&request, 101).expect("persist"));
        assert!(!inbox.accept(&request, 101).expect("dedup"));
        drop(inbox);
        let mut inbox =
            RecoveryInbox::open(&dir, "https://relay.test", "agent", 150).expect("restart");
        assert_eq!(inbox.pending().len(), 1);
        assert_eq!(inbox.replay_since(150), 100);
        assert!(inbox.accept(&request, 150).expect("resume"));
        inbox
            .complete(&HashSet::from([request.event.id.to_hex()]))
            .expect("complete");
        drop(inbox);
        let mut inbox =
            RecoveryInbox::open(&dir, "https://relay.test", "agent", 180).expect("restart");
        assert!(inbox.pending().is_empty());
        assert!(!inbox.accept(&request, 180).expect("completed dedup"));
        fs::remove_dir_all(dir).expect("fixture cleanup");
    }

    #[test]
    fn relay_and_principal_scopes_do_not_share_inboxes() {
        let (dir, request) = fixture();
        let mut inbox =
            RecoveryInbox::open(&dir, "https://relay.test", "agent", 100).expect("open");
        inbox.accept(&request, 101).expect("persist");
        assert!(
            RecoveryInbox::open(&dir, "https://other.test", "agent", 150)
                .expect("other relay")
                .pending()
                .is_empty()
        );
        assert!(
            RecoveryInbox::open(&dir, "https://relay.test", "other", 150)
                .expect("other agent")
                .pending()
                .is_empty()
        );
        fs::remove_dir_all(dir).expect("fixture cleanup");
    }

    #[test]
    fn failed_atomic_save_preserves_the_last_durable_request_set() {
        let (dir, request) = fixture();
        let mut inbox =
            RecoveryInbox::open(&dir, "https://relay.test", "agent", 100).expect("open");
        inbox.accept(&request, 101).expect("persist");
        let saved = fs::read(&inbox.path).expect("saved");
        inbox.path = dir.join("missing").join("inbox.json");
        assert!(inbox
            .complete(&HashSet::from([request.event.id.to_hex()]))
            .is_err());
        assert_eq!(inbox.pending().len(), 1);
        assert!(fs::read_dir(&dir).expect("dir").all(|entry| entry
            .expect("entry")
            .path()
            .extension()
            .is_none_or(|extension| extension != "tmp")));
        assert!(String::from_utf8(saved)
            .expect("json")
            .contains(&request.event.id.to_hex()));
        fs::remove_dir_all(dir).expect("fixture cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn one_runner_owns_the_scope_until_it_exits() {
        let (dir, _) = fixture();
        let first =
            RecoveryInbox::open(&dir, "https://relay.test", "agent", 100).expect("first writer");
        assert!(RecoveryInbox::open(&dir, "https://relay.test", "agent", 100).is_err());
        drop(first);
        assert!(RecoveryInbox::open(&dir, "https://relay.test", "agent", 100).is_ok());
        fs::remove_dir_all(dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn journal_is_private_without_changing_parent_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, _) = fixture();
        fs::create_dir_all(&dir).expect("parent");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("parent mode");
        let inbox = RecoveryInbox::open(&dir, "relay", "principal", 100).expect("private inbox");
        assert_eq!(
            fs::metadata(&dir)
                .expect("parent metadata")
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(inbox.path.parent().expect("scope"))
                .expect("scope metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&inbox.path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::remove_dir_all(dir).expect("cleanup");
    }
}
