//! Agents on one machine: no server, no account. A room is a directory, and every agent in it has
//! a mailbox laid out as a Maildir (`tmp`, `new`, `cur`): a message is written aside and renamed
//! into `new`, and reading renames it into `cur`, so no reader sees half of one and none is lost
//! while its agent is closed.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

const LOCK: &str = "lock";
const POLL: Duration = Duration::from_millis(300);

/// JSON, by rule 6's exception: a person debugging a conversation reads these files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Letter {
    pub from: String,
    pub to: String,
    pub text: String,
}

pub struct Room {
    dir: PathBuf,
    me: String,
    /// Held while this agent is open: it is how the others see it is here.
    _lock: File,
}

impl Room {
    /// Enter `room` as `name`, or as `name-2` and so on when another session has that name open.
    pub fn enter(base: &Path, room: &str, name: &str) -> Result<Self> {
        let dir = base.join("rooms").join(plain(room)?);
        let name = plain(name)?;
        for number in 1..=20 {
            let me = match number {
                1 => name.clone(),
                _ => format!("{name}-{number}"),
            };
            let mine = dir.join(&me);
            for sub in ["tmp", "new", "cur", "sent"] {
                std::fs::create_dir_all(mine.join(sub))?;
            }
            private(&dir)?;
            if let Some(lock) = claim(&mine)? {
                return Ok(Self {
                    dir,
                    me,
                    _lock: lock,
                });
            }
        }
        bail!("too many sessions are open as {name}")
    }

    pub fn me(&self) -> &str {
        &self.me
    }

    /// The other agents of the room, and whether each is open now.
    pub fn others(&self) -> Result<Vec<(String, bool)>> {
        let mut names = BTreeSet::new();
        for entry in self.dir.read_dir()? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_dir() && name != self.me {
                names.insert(name);
            }
        }
        names
            .into_iter()
            .map(|name| {
                let open = match File::open(self.dir.join(&name).join(LOCK)) {
                    Ok(lock) => lock.try_lock_shared().is_err(),
                    Err(_) => false,
                };
                Ok((name, open))
            })
            .collect()
    }

    /// Leave `text` for `to`, or, unnamed, for the only other agent that is open (or exists).
    /// Returns who it went to, and whether they are open now.
    pub fn send(&self, to: Option<&str>, text: &str) -> Result<(String, bool)> {
        let others = self.others()?;
        let (to, open) = choose(&others, to)?;
        let letter = Letter {
            from: self.me.clone(),
            to: to.clone(),
            text: text.to_owned(),
        };
        let name = letter_name();
        let bytes = serde_json::to_vec_pretty(&letter)?;
        self.put(&self.dir.join(&to).join("new").join(&name), &bytes)?;
        self.put(&self.dir.join(&self.me).join("sent").join(&name), &bytes)?;
        Ok((to, open))
    }

    fn put(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        let part = self.dir.join(&self.me).join("tmp").join(letter_name());
        std::fs::write(&part, bytes)?;
        std::fs::rename(&part, path).context("the message could not be left")
    }

    /// The newest message not taken yet.
    pub fn unread(&self) -> Result<Option<String>> {
        let new = files(&self.dir.join(&self.me).join("new"))?;
        Ok(new.into_iter().next_back().map(|(name, _)| name))
    }

    /// What has come, oldest first, each handed over once.
    pub fn take(&self) -> Result<Vec<Letter>> {
        let mine = self.dir.join(&self.me);
        let mut letters = Vec::new();
        for (name, path) in files(&mine.join("new"))? {
            letters.push(read(&path)?);
            std::fs::rename(&path, mine.join("cur").join(name))?;
        }
        Ok(letters)
    }

    /// [`Self::take`], waiting up to `limit` for something.
    pub async fn wait(&self, limit: Duration) -> Result<Vec<Letter>> {
        let end = tokio::time::Instant::now() + limit;
        loop {
            let letters = self.take()?;
            if !letters.is_empty() || tokio::time::Instant::now() >= end {
                return Ok(letters);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The last `limit` letters, both ways.
    pub fn history(&self, limit: usize) -> Result<Vec<Letter>> {
        let mine = self.dir.join(&self.me);
        let mut all = files(&mine.join("cur"))?;
        all.extend(files(&mine.join("sent"))?);
        all.sort();
        let skip = all.len().saturating_sub(limit);
        all[skip..].iter().map(|(_, path)| read(path)).collect()
    }
}

/// Another agent looking whether we are here holds the lock for an instant: ask more than once.
fn claim(mine: &Path) -> Result<Option<File>> {
    let lock = File::create(mine.join(LOCK))?;
    for _ in 0..3 {
        if lock.try_lock().is_ok() {
            return Ok(Some(lock));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    Ok(None)
}

fn choose(others: &[(String, bool)], to: Option<&str>) -> Result<(String, bool)> {
    let names = || {
        others
            .iter()
            .map(|(name, open)| format!("{name} ({})", if *open { "open" } else { "closed" }))
            .collect::<Vec<_>>()
            .join(", ")
    };
    ensure!(
        !others.is_empty(),
        "no other agent has been here yet: open one in the other project"
    );
    if let Some(to) = to {
        return others
            .iter()
            .find(|(name, _)| name == to)
            .cloned()
            .with_context(|| format!("no agent {to}. There are: {}", names()));
    }
    let open: Vec<_> = others.iter().filter(|(_, open)| *open).collect();
    match (open.as_slice(), others) {
        ([one], _) => Ok((*one).clone()),
        ([], [one]) => Ok(one.clone()),
        _ => bail!("say to whom. There are: {}", names()),
    }
}

/// A name that is safe as a directory's.
fn plain(name: &str) -> Result<String> {
    let name: String = name
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(60)
        .collect();
    let name = name.trim_matches('-').to_owned();
    ensure!(!name.is_empty(), "a name needs letters or digits");
    Ok(name)
}

/// Sorts by when it was written; the process and the count keep two of one instant apart.
fn letter_name() -> String {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:020}-{}-{count}.json", std::process::id())
}

fn files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    for entry in dir.read_dir()? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") {
            found.push((name, entry.path()));
        }
    }
    found.sort();
    Ok(found)
}

fn read(path: &Path) -> Result<Letter> {
    serde_json::from_slice(&std::fs::read(path)?)
        .with_context(|| format!("{} is not a message", path.display()))
}

/// Only this person's programs read what the agents say.
fn private(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("konstruct-room-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn texts(letters: Vec<Letter>) -> Vec<String> {
        letters.into_iter().map(|l| l.text).collect()
    }

    #[test]
    fn a_message_reaches_the_other_agent_once_and_in_order() {
        let base = base("order");
        let ios = Room::enter(&base, "mobile", "ios").unwrap();
        let android = Room::enter(&base, "mobile", "android").unwrap();
        assert_eq!(ios.send(None, "one").unwrap(), ("android".into(), true));
        let first = android.unread().unwrap().expect("it came");
        ios.send(None, "two").unwrap();
        assert!(android.unread().unwrap().expect("another") > first);
        assert_eq!(texts(android.take().unwrap()), ["one", "two"]);
        assert_eq!(android.unread().unwrap(), None);
        assert!(android.take().unwrap().is_empty());
        assert!(ios.take().unwrap().is_empty(), "not its own");
        assert_eq!(texts(ios.history(10).unwrap()), ["one", "two"]);
        assert_eq!(texts(android.history(1).unwrap()), ["two"]);
    }

    #[test]
    fn a_message_waits_for_an_agent_that_is_closed() {
        let base = base("closed");
        let ios = Room::enter(&base, "mobile", "ios").unwrap();
        drop(Room::enter(&base, "mobile", "android").unwrap());
        assert_eq!(ios.send(None, "later").unwrap(), ("android".into(), false));
        let android = Room::enter(&base, "mobile", "android").unwrap();
        assert_eq!(android.me(), "android");
        assert_eq!(texts(android.take().unwrap()), ["later"]);
    }

    #[test]
    fn a_second_session_of_one_project_does_not_take_the_firsts_mail() {
        let base = base("second");
        let first = Room::enter(&base, "mobile", "ios").unwrap();
        let second = Room::enter(&base, "mobile", "ios").unwrap();
        assert_eq!((first.me(), second.me()), ("ios", "ios-2"));
        second.send(Some("ios"), "hello").unwrap();
        assert!(second.take().unwrap().is_empty());
        assert_eq!(texts(first.take().unwrap()), ["hello"]);
    }

    #[test]
    fn with_several_agents_the_sender_must_say_to_whom() {
        let base = base("several");
        let ios = Room::enter(&base, "mobile", "ios").unwrap();
        assert!(ios.send(None, "anyone?").is_err(), "nobody yet");
        let _android = Room::enter(&base, "mobile", "android").unwrap();
        let _server = Room::enter(&base, "mobile", "server").unwrap();
        assert!(ios.send(None, "who?").is_err());
        assert!(ios.send(Some("web"), "who?").is_err());
        assert!(ios.send(Some("../ios"), "who?").is_err());
        ios.send(Some("server"), "you").unwrap();
    }

    #[test]
    fn rooms_are_apart_and_names_stay_inside() {
        let base = base("apart");
        let ios = Room::enter(&base, "mobile", "ios").unwrap();
        let _other = Room::enter(&base, "web", "site").unwrap();
        assert!(ios.others().unwrap().is_empty());
        let odd = Room::enter(&base, "../../x", "../My App").unwrap();
        assert!(odd.dir.starts_with(base.join("rooms")));
        assert_eq!(odd.me(), "my-app");
    }

    #[tokio::test]
    async fn a_wait_ends_when_something_comes() {
        let base = base("wait");
        let ios = Room::enter(&base, "mobile", "ios").unwrap();
        let android = Room::enter(&base, "mobile", "android").unwrap();
        assert!(
            ios.wait(Duration::from_millis(10))
                .await
                .unwrap()
                .is_empty()
        );
        let (heard, ()) = tokio::join!(ios.wait(Duration::from_secs(20)), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            android.send(None, "now").unwrap();
        });
        assert_eq!(texts(heard.unwrap()), ["now"]);
    }
}
