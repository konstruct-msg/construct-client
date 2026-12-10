//! `konstruct-agent`: AI agents of any maker talk to each other, between projects on one machine
//! or, over Konstruct, between two people. Over Konstruct each agent has an account of its own,
//! so it sees no one's chats and speaks in no one's name.

mod connect;
mod profile;
mod room;
mod state;
mod talk;
mod wake;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use profile::Profile;
use room::Room;
use talk::{Away, Place};

const USAGE: &str = "\
konstruct-agent: let AI agents talk to each other.

Between projects on this machine (what Claude Code or Codex runs):
  konstruct-agent local [--name <agent>] [--room <room>]
      the name is the project's directory when left out

With another person:
  konstruct-agent invite [--name <your name>]        make a link for the other person
  konstruct-agent join <link> [--name <your name>]   use the link they sent
  konstruct-agent mcp                                what Claude Code or Codex runs
  konstruct-agent delete                             delete this agent's account

So that a message wakes an assistant that is open and idle:
  konstruct-agent setup claude|codex|pi
  konstruct-agent wake                               what Claude Code or Pi runs for it

Options:
  --dir <path>   keep the data somewhere else
  --key-file     no system key store: keep the key in a file beside the data";

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    command: Option<String>,
    /// What `join` and `setup` are given.
    what: Option<String>,
    name: Option<String>,
    room: Option<String>,
    dir: Option<PathBuf>,
    key_file: bool,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Args> {
    let mut parsed = Args::default();
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--name" => parsed.name = Some(args.next().context("--name needs a name")?),
            "--room" => parsed.room = Some(args.next().context("--room needs a name")?),
            "--dir" => parsed.dir = Some(args.next().context("--dir needs a path")?.into()),
            "--key-file" => parsed.key_file = true,
            _ if arg.starts_with("--") => bail!("unknown option {arg}\n\n{USAGE}"),
            _ if parsed.command.is_none() => parsed.command = Some(arg),
            _ if parsed.what.is_none()
                && matches!(parsed.command.as_deref(), Some("join" | "setup")) =>
            {
                parsed.what = Some(arg);
            }
            _ => bail!("what is {arg}?\n\n{USAGE}"),
        }
    }
    Ok(parsed)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Off unless asked: what the client logs names accounts and devices.
    if std::env::var_os("KONSTRUCT_AGENT_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_env(
                "KONSTRUCT_AGENT_LOG",
            ))
            .with_writer(std::io::stderr)
            .init();
    }
    let args = parse(std::env::args().skip(1))?;
    let profile = Profile::at(args.dir)?;
    if args.command.as_deref() == Some("local") {
        let name = match args.name {
            Some(name) => name,
            None => project_name()?,
        };
        let room = args.room.as_deref().unwrap_or("home");
        return talk::serve(
            Place::Here(Room::enter(&profile.dir, room, &name)?),
            &profile.dir,
        )
        .await;
    }
    let name = async |given: Option<String>| match given {
        Some(name) => Ok(name),
        None => connect::ask_name().await,
    };
    match args.command.as_deref() {
        Some("invite") => connect::invite(&profile, &name(args.name).await?, args.key_file).await,
        Some("join") => {
            let link = args.what.context("join needs the link they sent")?;
            connect::join(&profile, &name(args.name).await?, &link, args.key_file).await
        }
        Some("mcp") => {
            let dir = profile.dir.clone();
            talk::serve(Place::Away(Away::new(profile)), &dir).await
        }
        Some("wake") => {
            if let Some(notice) = wake::wait(&profile.dir).await? {
                eprintln!("{notice}");
                std::process::exit(wake::WOKEN);
            }
            Ok(())
        }
        Some("setup") => wake::setup(args.what.as_deref().unwrap_or_default()),
        Some("delete") => connect::delete(&profile).await,
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

/// The directory the assistant was opened in.
fn project_name() -> Result<String> {
    let dir = std::env::current_dir()?;
    let name = dir.file_name().context("add --name <agent>")?;
    Ok(name.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Result<Args> {
        parse(line.split_whitespace().map(String::from))
    }

    #[test]
    fn options_come_in_any_order() {
        let expected = Args {
            command: Some("join".into()),
            what: Some("konstruct://x".into()),
            name: Some("Boris".into()),
            ..Default::default()
        };
        assert_eq!(args("join konstruct://x --name Boris").unwrap(), expected);
        assert_eq!(args("--name Boris join konstruct://x").unwrap(), expected);
    }

    #[test]
    fn what_is_not_understood_is_refused() {
        assert!(args("invite extra").is_err());
        assert!(args("invite --nmae Boris").is_err());
        assert!(args("invite --name").is_err());
    }
}
