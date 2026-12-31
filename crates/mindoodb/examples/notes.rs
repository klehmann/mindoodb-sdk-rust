//! Shared notes for the terminal. `cargo run --example notes` tells what it can do.
use mindoodb::{field, json, Atomic, Doc, Query, Sort, Tenant, Timestamp};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

const HELP: &str = "\
notes DIRECTORY create LABEL NAME        found a tenant, NAME is such as \"Anna Smith/Acme\"
notes DIRECTORY join LINK NAME DEVICE    ask to be let into one, then wait for it
notes DIRECTORY add TEXT
notes DIRECTORY list [WORDS]
notes DIRECTORY done NUMBER              as in the list
notes DIRECTORY publish URL [FILE]       put it on a server, FILE is the identity of who may do that,
                                         not needed if anybody may, as on https://demo-server1.mindoodb.com
notes DIRECTORY invite                   make a link
notes DIRECTORY requests                 let in those who followed it
notes DIRECTORY sync
notes DIRECTORY follow                   show the list, and again after every change, by whomever

The password is taken from NOTES_PASSWORD, or asked for. That of the identity is taken from SERVER_PASSWORD, or asked for.";

#[derive(Serialize, Deserialize)]
struct Note {
    title: String,
    /// Replaced as a whole. A text would merge letter by letter.
    state: Atomic,
    written: Timestamp,
}

fn ask(question: &str) -> std::io::Result<String> {
    print!("{question} ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}
fn secret(variable: &str, question: &str) -> std::io::Result<String> {
    std::env::var(variable).or_else(|_| ask(question))
}
fn open_notes() -> Query {
    Query::from(field("state").eq("open")).sort(Sort::ascending("written"))
}
fn print(notes: &[Doc<Note>]) {
    for (n, note) in notes.iter().enumerate() {
        println!("{:3}  {}  {}", n + 1, &note.fields.written.to_string()[..10], note.fields.title);
    }
}
/// Asks every 15 seconds; servers limit it.
fn wait_to_get_in(directory: &Path, password: &str) -> mindoodb::Result<Tenant> {
    loop {
        if let Some(team) = Tenant::enter(directory, password, None)? {
            return Ok(team);
        }
        std::thread::sleep(Duration::from_secs(Tenant::seconds_to_wait(directory).unwrap_or(0).max(15).into()));
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [directory, command, rest @ ..] = args.as_slice() else {
        println!("{HELP}");
        return Ok(());
    };
    let directory = Path::new(directory);
    let password = secret("NOTES_PASSWORD", "Password:")?;
    let team = match (*command, rest) {
        ("create", [label, name]) => {
            let team = Tenant::create(directory, label, name, &password)?;
            println!("founded {} ({})", team.label()?, team.id());
            return Ok(());
        }
        ("join", [link, name, device]) => {
            let code = Tenant::ask_to_join(directory, link, name, &password, device)?;
            println!("Tell the administrator this code: {code}");
            let team = wait_to_get_in(directory, &password)?;
            println!("in, {} new entries", team.sync(&["notes"])?.received);
            return Ok(());
        }
        // Somebody ended `join` before the administrator had decided.
        _ if Tenant::waiting_code(directory)?.is_some() => wait_to_get_in(directory, &password)?,
        _ => Tenant::open(directory, &password)?,
    };
    let notes = team.database("notes");
    match (*command, rest) {
        ("add", [title]) => {
            notes.create(&Note { title: (*title).into(), state: "open".into(), written: Timestamp::now() })?;
        }
        ("list", []) => print(&notes.query(open_notes())?),
        ("list", [words]) => {
            notes.enable_search(&["title"])?;
            print(&notes.query(open_notes().text(words))?);
        }
        ("done", [number]) => {
            let all = notes.query::<Note>(open_notes())?;
            let note = number.parse::<usize>()?.checked_sub(1).and_then(|n| all.get(n)).ok_or("there is no such note")?;
            notes.update(&note.id, &json!({ "state": Atomic("done") }))?;
        }
        ("publish", [url, file]) => {
            team.publish(url, Some((&std::fs::read_to_string(file)?, &secret("SERVER_PASSWORD", "Password of the identity:")?)))?;
            team.sync(&["notes"])?;
        }
        ("publish", [url]) => {
            team.publish(url, None)?;
            team.sync(&["notes"])?;
        }
        ("invite", []) => println!("{}", team.invite(None, 7, None)?),
        ("requests", []) => {
            for request in team.join_requests()? {
                // Whoever found the link could have asked. The code shows that it is really them.
                let answer = ask(&format!("{} with {}. Do they see the code {}? [y/n]", request.name, request.device, request.code))?;
                if answer == "y" {
                    team.decide_request(&request, true)?
                } else {
                    team.decide_request(&request, false)?
                }
            }
        }
        ("sync", []) => {
            let done = team.sync_with_progress(&["notes"], |p| eprint!("\r{:3.0} %", p.fraction * 100.))?;
            eprintln!();
            println!("{} received, {} sent", done.received, done.sent);
        }
        ("follow", []) => {
            // The closure runs on a thread of its own. It is told at the start, and whenever something is new on the server.
            let own = team.clone();
            let sync = move || _ = own.sync(&["notes"]).map_err(|e| eprintln!("{e}"));
            let _news = team.server().map(|_| team.on_server_change(sync)).transpose()?;
            for now in notes.observe::<Note>(open_notes())? {
                println!("---- {}", Timestamp::now());
                print(&now?);
            }
        }
        _ => println!("{HELP}"),
    }
    Ok(())
}
