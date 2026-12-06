//! Operator-owned linked profiles. Pairing never opens the default data/config directory
//! or runs the screens' legacy session migration. This is not a network sandbox.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use construct_core::cfe::CfeMessageType;
use serde::Deserialize;

use super::auth::{SESSION_KEY, approved_join, keep_link_keys};
use crate::{grpc::GrpcClient, local_data::DataDir, local_store::LocalStore};

mod disclosure;
pub use disclosure::LinkedSession;
pub(crate) use disclosure::ReadAccess;

/// A local policy file edited by the operator, not supplied by an MCP request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    server: String,
    peer_id: PermittedPeer,
}

/// An account explicitly chosen in operator configuration, never learned from message text.
#[derive(Deserialize, Clone)]
#[serde(try_from = "String")]
pub struct PermittedPeer(String);

impl TryFrom<String> for PermittedPeer {
    type Error = anyhow::Error;
    fn try_from(value: String) -> Result<Self> {
        let id: uuid::Uuid = value.parse().context("peer_id must be an account UUID")?;
        ensure!(
            !id.is_nil() && id.to_string() == value,
            "expected canonical peer account ID"
        );
        Ok(Self(value))
    }
}

impl PermittedPeer {
    pub fn account_id(&self) -> &str {
        &self.0
    }
}

/// A named, locked profile. One local OS account owns its configuration and directory.
pub struct LinkedProfile {
    data: DataDir,
    settings: Settings,
    config: PathBuf,
    policy: Vec<u8>,
}

fn profile_dir(base: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        (1..=48).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "invalid profile name"
    );
    Ok(base.join(format!("construct-linked-{name}")))
}

impl LinkedProfile {
    /// Lock the profile and load its operator config. No default server or default peer.
    pub fn open(name: &str) -> Result<Self> {
        let base = dirs::data_local_dir().context("no local data directory")?;
        Self::open_at(&base, name)
    }

    fn open_at(base: &Path, name: &str) -> Result<Self> {
        let dir = profile_dir(base, name)?;
        std::fs::create_dir_all(&dir)?;
        ensure!(
            dir.symlink_metadata()?.is_dir(),
            "profile must be a directory, not a link"
        );
        // Even the lock file must not alias a file in a shell profile. The operator owns
        // this directory; this check does not defend against code running as the same UID.
        for entry in dir.read_dir()? {
            ensure!(
                !entry?.file_type()?.is_symlink(),
                "linked files are not allowed in a profile"
            );
        }
        let data = DataDir::open(&dir)?;
        let config = dir.join("config.json");
        // JSON exception: this is operator-written configuration, not session state.
        let policy =
            std::fs::read(&config).with_context(|| format!("configure {}", config.display()))?;
        let mut settings: Settings = serde_json::from_slice(&policy)?;
        let uri: http::Uri = settings.server.parse().context("invalid server URL")?;
        let authority = uri.authority().context("server URL needs a host")?;
        let host = authority.host();
        ensure!(
            uri.scheme_str() == Some("https")
                && !host.is_empty()
                && !host.contains(':')
                && !authority.as_str().contains('@')
                && uri.query().is_none()
                && matches!(uri.path(), "" | "/")
                && authority
                    .as_str()
                    .split_once(':')
                    .is_none_or(|(_, p)| p.parse::<u16>().is_ok_and(|v| v != 0)),
            "expected an explicit HTTPS server origin"
        );
        settings.server = format!("https://{authority}");
        Ok(Self {
            data,
            settings,
            config,
            policy,
        })
    }

    /// The one operator-approved account. Knowing this ID does not authenticate a device.
    pub fn permitted_peer(&self) -> &PermittedPeer {
        &self.settings.peer_id
    }

    /// Fresh profile only. Verify OS key storage *before* requesting a link. The operator
    /// sees the link code, never the session. No history transfer or stream starts here.
    pub async fn pair(self, show_code: impl FnOnce(String)) -> Result<()> {
        let store = self.data.create_linked_store()?;
        let join = match approved_join(&GrpcClient::new(&self.settings.server), show_code).await {
            Ok(join) => join,
            Err(error) => {
                // Only this attempt's fresh, empty store. Never reset a pre-existing profile.
                self.data
                    .wipe(Some(LocalStore::new(store, "")))
                    .context("failed to remove the unused store")?;
                return Err(error);
            }
        };
        persist_approval(store, join)
    }
}

fn persist_approval(store: construct_store::Store, join: super::auth::ApprovedJoin) -> Result<()> {
    let store = LocalStore::new(store, &join.session.user_id);
    keep_link_keys(&store, &join.key_record, join.cursor.as_deref())?;
    // Session last: a partially persisted join must not restore as a valid session.
    store.save_state(
        SESSION_KEY,
        CfeMessageType::ClientAuthSession,
        &join.session,
    )
}

#[cfg(test)]
mod tests;
