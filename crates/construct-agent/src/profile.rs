//! The agent's own directory: its Konstruct account (the client's encrypted store) and who it
//! talks to (`agent.json`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use construct_client::ClientConfig;
use serde::{Deserialize, Serialize};

const FILE: &str = "agent.json";
const GIVEN: &str = "given";
const SERVER: &str = "https://ams.konstruct.cc:443";

/// JSON, by rule 6's exception: a person may read and edit this file by hand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    /// The one account this agent talks to, accepted by its person in the terminal.
    pub peer_id: String,
    /// What to call it.
    pub peer_name: String,
}

#[derive(Clone)]
pub struct Profile {
    pub dir: PathBuf,
}

impl Profile {
    /// `dir`, or the default one. Two agents on one machine need two directories.
    pub fn at(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(dir) => std::path::absolute(dir)?,
            None => dirs::data_local_dir()
                .context("cannot locate the data directory")?
                .join("konstruct-agent"),
        };
        Ok(Self { dir })
    }

    pub fn client_config(&self, key_file: bool) -> ClientConfig {
        ClientConfig {
            server_url: SERVER.into(),
            transport: Default::default(),
            no_encrypt: key_file,
            pq_active: true,
        }
    }

    /// Who this agent talks to; `None` before it is connected to anyone.
    pub fn peer(&self) -> Result<Option<Peer>> {
        let path = self.dir.join(FILE);
        match std::fs::read(&path) {
            Ok(bytes) => {
                Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
                    format!("{} is not readable", path.display())
                })?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| path.display().to_string()),
        }
    }

    pub fn require_no_peer(&self) -> Result<()> {
        ensure!(
            self.peer()?.is_none(),
            "this agent already talks to someone. To start over: konstruct-agent delete"
        );
        Ok(())
    }

    pub fn set_peer(&self, peer: &Peer) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        write_whole(&self.dir.join(FILE), &serde_json::to_vec_pretty(peer)?)
    }

    pub fn forget_peer(&self) -> Result<()> {
        for file in [FILE, GIVEN] {
            match std::fs::remove_file(self.dir.join(file)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(())
    }

    /// The ids of the messages an assistant has been given.
    pub fn given(&self) -> Result<HashSet<String>> {
        match std::fs::read_to_string(self.dir.join(GIVEN)) {
            Ok(ids) => Ok(ids.lines().map(str::to_owned).collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn set_given(&self, ids: &HashSet<String>) -> Result<()> {
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        write_whole(&self.dir.join(GIVEN), ids.join("\n").as_bytes())
    }
}

/// Never leave half a file: a truncated one would read as a broken agent.
fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
    let part = path.with_extension("part");
    std::fs::write(&part, bytes)?;
    Ok(std::fs::rename(&part, path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh(name: &str) -> Profile {
        let dir =
            std::env::temp_dir().join(format!("konstruct-agent-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Profile { dir }
    }

    #[test]
    fn a_peer_is_remembered_and_forgotten() {
        let profile = fresh("peer");
        assert_eq!(profile.peer().unwrap(), None);
        profile.require_no_peer().unwrap();
        let peer = Peer {
            peer_id: "00000000-0000-4000-8000-000000000001".into(),
            peer_name: "Boris".into(),
        };
        profile.set_peer(&peer).unwrap();
        assert_eq!(profile.peer().unwrap(), Some(peer));
        assert!(profile.require_no_peer().is_err());
        profile.forget_peer().unwrap();
        assert_eq!(profile.peer().unwrap(), None);
    }

    #[test]
    fn an_unreadable_file_is_an_error_and_not_an_empty_agent() {
        let profile = fresh("broken");
        std::fs::create_dir_all(&profile.dir).unwrap();
        std::fs::write(profile.dir.join(FILE), b"{").unwrap();
        assert!(profile.peer().is_err());
        assert!(profile.require_no_peer().is_err());
    }
}
