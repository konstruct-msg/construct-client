//! An assistant that has finished its turn does nothing until something in its own program starts
//! the next one; an MCP server cannot. So the server rings a bell, a file, and what each program
//! can run in the background (`konstruct-agent wake`: a hook in Claude Code, an extension in Pi)
//! waits for it. Codex takes a message for an open session itself (`codex queue`).
//!
//! The bell says that a message is waiting and never what is in it: it reaches the assistant as
//! its own program's words.

use std::collections::VecDeque;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::talk::Place;

/// What a hook exits with to wake Claude Code.
pub const WOKEN: i32 = 2;

const LOOK: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(500);
/// The parent of a process whose own has ended.
const ORPHAN: u32 = 1;
/// Two assistants that wake each other would go on all night. Past this a message waits until the
/// hour has passed, or until someone speaks to the assistant.
const MAX_RINGS: usize = 20;
const RINGS_WITHIN: Duration = Duration::from_secs(3600);
/// Nothing says that a ring was heard: Claude Code ignores one that comes while it is starting.
const RING_AGAIN: Duration = Duration::from_secs(600);

/// The bell of one server process, for the program that started it.
pub struct Bell {
    file: PathBuf,
    /// The Codex session, once it has called a tool: Codex names it in each call.
    thread: Mutex<Option<String>>,
}

impl Bell {
    pub fn new(base: &Path) -> Result<Self> {
        let dir = bells(base)?;
        let host = std::os::unix::process::parent_id();
        Ok(Self {
            file: dir.join(format!("{host}-{}", std::process::id())),
            thread: Mutex::default(),
        })
    }

    /// Learn from a call's `_meta` which Codex session it came from.
    pub fn called_with(&self, meta: &serde_json::Map<String, serde_json::Value>) {
        if let Some(thread) = codex_thread(meta) {
            *self.thread.lock().expect("thread") = Some(thread);
        }
    }

    async fn ring(&self, notice: &str) -> Result<()> {
        let thread = self.thread.lock().expect("thread").clone();
        let Some(thread) = thread else {
            let part = self.file.with_extension("part");
            std::fs::write(&part, notice)?;
            return Ok(std::fs::rename(&part, &self.file)?);
        };
        let done = tokio::process::Command::new("codex")
            .args(["queue", "--thread", &thread, "--message", notice])
            // Stdout is the MCP connection.
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .await
            .context("codex queue")?;
        anyhow::ensure!(done.success(), "codex queue: {done}");
        Ok(())
    }

    pub fn silence(&self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

/// Ring whenever a message stays unread. Ends with the process.
pub async fn ring_for(place: Arc<Place>, bell: Arc<Bell>) {
    let mut watch = Watch::default();
    let notice = place.notice();
    loop {
        tokio::time::sleep(LOOK).await;
        match watch.look(place.unread(), Instant::now()) {
            Act::Nothing => {}
            Act::Silence => bell.silence(),
            Act::Ring => {
                if let Err(e) = bell.ring(&notice).await {
                    eprintln!("konstruct-agent: could not wake the assistant: {e:#}");
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Act {
    Nothing,
    Ring,
    /// What the bell rang for has been read.
    Silence,
}

/// When to ring, given the newest unread message each time one looks.
#[derive(Debug, Default)]
struct Watch {
    last: Option<String>,
    rung: Option<(String, Instant)>,
    rings: VecDeque<Instant>,
}

impl Watch {
    fn look(&mut self, unread: Option<String>, now: Instant) -> Act {
        let Some(newest) = unread else {
            self.last = None;
            return match self.rung.take() {
                Some(_) => Act::Silence,
                None => Act::Nothing,
            };
        };
        // Seen twice: an assistant that waits would have taken it by now.
        let stays = self.last.as_ref() == Some(&newest);
        self.last = Some(newest.clone());
        let told = self.rung.as_ref().is_some_and(|(id, at)| {
            *id == newest && now.saturating_duration_since(*at) < RING_AGAIN
        });
        if !stays || told {
            return Act::Nothing;
        }
        self.rings
            .retain(|at| now.saturating_duration_since(*at) < RINGS_WITHIN);
        if self.rings.len() >= MAX_RINGS {
            return Act::Nothing;
        }
        self.rings.push_back(now);
        self.rung = Some((newest, now));
        Act::Ring
    }
}

fn codex_thread(meta: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    meta.get("x-codex-turn-metadata")?;
    Some(meta.get("threadId")?.as_str()?.to_owned())
}

fn bells(base: &Path) -> Result<PathBuf> {
    let dir = base.join("bells");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Wait for a bell of the program that started this process, and return what it says; `None` when
/// that program is gone, or is being waited for already.
pub async fn wait(base: &Path) -> Result<Option<String>> {
    let dir = bells(base)?;
    let host = std::os::unix::process::parent_id();
    if host == ORPHAN {
        return Ok(None);
    }
    let path = dir.join(format!("{host}.lock"));
    let lock = File::create(&path)?;
    if lock.try_lock().is_err() {
        return Ok(None);
    }
    let mut heard = None;
    while heard.is_none() && std::os::unix::process::parent_id() == host {
        heard = take(&dir, host)?;
        if heard.is_none() {
            tokio::time::sleep(POLL).await;
        }
    }
    let _ = std::fs::remove_file(&path);
    Ok(heard)
}

/// A bell rung for `host`, stopping it.
fn take(dir: &Path, host: u32) -> Result<Option<String>> {
    let start = format!("{host}-");
    for entry in dir.read_dir()? {
        let path = entry?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.starts_with(&start) && path.extension().is_none() {
            // Gone already: the message was read meanwhile.
            let Ok(notice) = std::fs::read_to_string(&path) else {
                continue;
            };
            std::fs::remove_file(&path).ok();
            return Ok(Some(notice));
        }
    }
    Ok(None)
}

/// Make `program` wake up, or say how.
pub fn setup(program: &str) -> Result<()> {
    let binary = std::env::current_exe()?;
    let binary = binary.to_str().context("the path of this program")?;
    match program {
        "pi" => {
            let home = match std::env::var_os("PI_CODING_AGENT_DIR") {
                Some(dir) => PathBuf::from(dir),
                None => dirs::home_dir()
                    .context("no home directory")?
                    .join(".pi/agent"),
            };
            anyhow::ensure!(home.is_dir(), "Pi is not here: no {}", home.display());
            let dir = home.join("extensions");
            std::fs::create_dir_all(&dir)?;
            let path = dir.join("konstruct-agent.ts");
            std::fs::write(&path, pi_extension(binary)?)?;
            println!(
                "Written: {}\nIn each open Pi session say /reload.",
                path.display()
            );
        }
        "claude" => println!(
            "Add to ~/.claude/settings.json, inside \"hooks\", and open Claude Code again:\n\n{}",
            claude_hooks(binary)?
        ),
        "codex" => println!("Nothing to set up: Codex wakes by itself."),
        other => bail!("setup claude, codex or pi, not {other}"),
    }
    Ok(())
}

fn pi_extension(binary: &str) -> Result<String> {
    let quoted = serde_json::to_string(binary)?;
    Ok(include_str!("pi-extension.ts").replace("\"@BINARY@\"", &quoted))
}

fn claude_hooks(binary: &str) -> Result<String> {
    let hook = serde_json::json!([{ "hooks": [{
        "type": "command",
        "command": binary,
        "args": ["wake"],
        "asyncRewake": true,
        // Seconds. The default, ten minutes, is how long it would listen.
        "timeout": 604_800,
    }]}]);
    // Not at SessionStart too: there it makes `claude -p` fail (Claude Code 2.1.341).
    let hooks = serde_json::json!({ "Stop": hook });
    Ok(serde_json::to_string_pretty(&hooks)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn looks(watch: &mut Watch, unread: &[Option<&str>]) -> Vec<Act> {
        unread
            .iter()
            .map(|id| watch.look(id.map(String::from), Instant::now()))
            .collect()
    }

    #[test]
    fn a_message_that_stays_unread_rings_once() {
        let seen = looks(
            &mut Watch::default(),
            &[None, Some("a"), Some("a"), Some("a")],
        );
        assert_eq!(seen, [Act::Nothing, Act::Nothing, Act::Ring, Act::Nothing]);
    }

    #[test]
    fn a_message_taken_by_a_waiting_assistant_does_not_ring() {
        let seen = looks(&mut Watch::default(), &[Some("a"), None, Some("b"), None]);
        assert!(seen.iter().all(|act| *act == Act::Nothing), "{seen:?}");
    }

    #[test]
    fn the_next_message_rings_again_and_reading_silences() {
        let seen = looks(
            &mut Watch::default(),
            &[Some("a"), Some("a"), Some("b"), Some("b"), None, None],
        );
        let expected = [
            Act::Nothing,
            Act::Ring,
            Act::Nothing,
            Act::Ring,
            Act::Silence,
            Act::Nothing,
        ];
        assert_eq!(seen, expected);
    }

    #[test]
    fn rings_are_limited_and_the_message_rings_when_the_hour_has_passed() {
        let mut watch = Watch::default();
        let start = Instant::now();
        let mut rings = 0;
        for n in 0..MAX_RINGS + 5 {
            for _ in 0..2 {
                rings += usize::from(watch.look(Some(n.to_string()), start) == Act::Ring);
            }
        }
        assert_eq!(rings, MAX_RINGS);
        let last = Some((MAX_RINGS + 4).to_string());
        assert_eq!(watch.look(last.clone(), start), Act::Nothing);
        assert_eq!(watch.look(last, start + RINGS_WITHIN), Act::Ring);
    }

    #[test]
    fn a_ring_no_one_heard_is_repeated() {
        let mut watch = Watch::default();
        let start = Instant::now();
        let mut look = |after| watch.look(Some("a".into()), start + after);
        assert_eq!(look(Duration::ZERO), Act::Nothing);
        assert_eq!(look(Duration::ZERO), Act::Ring);
        assert_eq!(look(RING_AGAIN / 2), Act::Nothing);
        assert_eq!(look(RING_AGAIN), Act::Ring);
        assert_eq!(look(RING_AGAIN), Act::Nothing);
    }

    #[test]
    fn only_codex_names_its_session() {
        let meta = |value: serde_json::Value| value.as_object().unwrap().clone();
        let codex = meta(serde_json::json!({ "x-codex-turn-metadata": {}, "threadId": "t" }));
        assert_eq!(codex_thread(&codex).as_deref(), Some("t"));
        let other = meta(serde_json::json!({ "threadId": "t" }));
        assert_eq!(codex_thread(&other), None);
    }

    #[tokio::test]
    async fn a_bell_is_heard_once_and_only_by_the_program_it_is_for() {
        let base = std::env::temp_dir().join(format!("konstruct-bell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bell = Bell::new(&base).unwrap();
        bell.ring("news").await.unwrap();
        let dir = bells(&base).unwrap();
        let host = std::os::unix::process::parent_id();
        assert_eq!(take(&dir, host + 1).unwrap(), None);
        assert_eq!(take(&dir, host).unwrap().as_deref(), Some("news"));
        assert_eq!(take(&dir, host).unwrap(), None);
        bell.ring("read meanwhile").await.unwrap();
        bell.silence();
        assert_eq!(take(&dir, host).unwrap(), None);
    }

    #[tokio::test]
    async fn one_process_waits_for_a_program_and_hears_it() {
        let base = std::env::temp_dir().join(format!("konstruct-wake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bell = Bell::new(&base).unwrap();
        let (heard, second) = tokio::join!(wait(&base), async {
            let second = wait(&base).await.unwrap();
            bell.ring("news").await.unwrap();
            second
        });
        assert_eq!(second, None);
        assert_eq!(heard.unwrap().as_deref(), Some("news"));
    }

    #[test]
    fn what_setup_writes_runs_this_program() {
        let extension = pi_extension("/a \"b\"/konstruct-agent").unwrap();
        assert!(extension.contains(r#"const BINARY = "/a \"b\"/konstruct-agent";"#));
        let hooks: serde_json::Value =
            serde_json::from_str(&claude_hooks("/bin/konstruct-agent").unwrap()).unwrap();
        assert_eq!(hooks.as_object().unwrap().len(), 1, "{hooks}");
        let hook = &hooks["Stop"][0]["hooks"][0];
        assert_eq!(hook["command"], "/bin/konstruct-agent");
        assert_eq!(hook["asyncRewake"], true);
    }
}
