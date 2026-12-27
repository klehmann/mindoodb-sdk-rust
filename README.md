# MindooDB for Rust

MindooDB is a database that people share: documents and files that are on the device, work without a connection, and sync with others
through a server that cannot read them. This package has all of it for programs in Rust, with its own small library inside. No other
program has to run on the device, and no account with anybody is needed.

> **Not public yet.** This repository is private and version 0.0.5 is for trying it out. Names may still change.

MindooDB has the [Apache License 2.0](LICENSE): apps with it can be sold, and need not be open. `THIRD-PARTY.txt` has the licences of what is
built in, such as SQLCipher. Apps have to show these to people, usually on a page "Licences".

This package is different in one way: it has the source of that library, and is compiled together with your program.

## Add it to a program

Rust 1.95 or later, and a C compiler for SQLite. It runs on macOS, Linux and Windows. For browsers there is the package for the web.

```toml
# Cargo.toml
[dependencies]
mindoodb = { git = "https://github.com/klehmann/mindoodb-sdk-rust", tag = "0.0.5" }
serde = { version = "1", features = ["derive"] }
```

```toml
# .cargo/config.toml, next to Cargo.toml
[env]
# SQLCipher takes its cryptography from MindooDB, so nobody needs OpenSSL.
LIBSQLITE3_FLAGS = "-DSQLCIPHER_CRYPTO_CUSTOM=mindoodb_cipher_setup"
```

Cargo only reads the second file of your own project, so it cannot come with the package. If it is missing, the build says so.
As long as this repository is private, Cargo has to ask Git for the password: add `[net]` with `git-fetch-with-cli = true` there.

## First steps

```rust
use mindoodb::{Query, Result, Sort, Tenant};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Item { title: String, done: bool }

fn main() -> Result<()> {
    let directory = "data/team";
    let password = "secret";
    let team = if Tenant::exists(directory) { Tenant::open(directory, password)? }
        else { Tenant::create(directory, "Our shopping", "Anna Smith/Acme", password)? };

    let list = team.database("shopping");
    list.create(&Item { title: "Milk".into(), done: false })?;
    for items in list.observe::<Item>(Query::new().sort(Sort::ascending("title")))? {
        println!("{}", items?.len());   // now and after every change
    }
    Ok(())
}
```

**[The guide](GUIDE.md)** goes on from here: async programs, a second person, sync, search, views, files, drafts. `cargo doc --open -p mindoodb`
has every call.

## The example

`notes` keeps shared notes in the terminal: it makes a tenant, or joins one with an invitation, syncs, and follows changes.

```sh
cargo run --example notes -- /tmp/anna create "Our notes" "Anna Smith/Acme"
cargo run --example notes -- /tmp/anna add "Buy milk"
cargo run --example notes -- /tmp/anna list
```

## Good to know

- The data is in the directory you name, as SQLite with SQLCipher. The password protects the private keys, from which the keys of
  the databases come. [Where it is, the format, another password, backups](GUIDE.md#your-data-on-the-device).
- **On a server** each person whose data it works with has a directory and a `Tenant` of their own, which all threads can use. There can be many
  at the same time. The keys of all open ones are in the memory of your process.
- Calls wait and need no async runtime. In one, run them with something like `tokio::task::spawn_blocking`.
- Sync from device to device brings Iroh and Tokio. Without it the program is smaller: `default-features = false`.
- Your program can use `rusqlite` too, in the same version, and gets SQLite with SQLCipher then.
- For a small program, set `lto = "thin"` and `codegen-units = 1` in `[profile.release]`. An optimized build also makes tests much faster than
  `opt-level = 0`: deriving a key from a password takes seconds there. Set `[profile.dev.package."*"]` to `opt-level = 2`.
