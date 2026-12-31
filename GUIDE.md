# Guide

## A shared list in five minutes

Add the package as the README says, create a tenant, show a query.

> **Five words you need**
>
> - A **tenant** is what a group of people shares: a family, a team, a company. It has its own keys, and nobody outside can read it.
> - A **database** is a part of a tenant, such as `team.database("shopping")`. It is there as soon as you write to it.
> - A **document** is a JSON object with an id, a history and files. Fields that two people change at the same time are merged.
> - The **administrator** founded the tenant and lets others in. The app that calls `Tenant::create` is the first one.
> - A **sync** exchanges what is new with a server. Until then everything stays on the device, and nothing waits for it.

### A program, a service, an app

```rust
use mindoodb::{field, json, Atomic, Query, Result, Sort, Tenant};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Item {
    title: String,
    done: bool,
}

fn shopping(password: &str) -> Result<()> {
    let directory = "data/team";
    let team = if Tenant::exists(directory) {
        Tenant::open(directory, password)?
    } else {
        Tenant::create(directory, "Our shopping", "Anna Smith/Acme", password)?
    };
    let list = team.database("shopping");
    let id = list.create(&Item { title: "Milk".into(), done: false })?;
    list.update(&id, &json!({ "done": true }))?;

    // The result now, and again after every change, by whomever. The loop waits for the next one.
    for items in list.observe::<Item>(Query::new().sort(Sort::ascending("title")))? {
        for item in items? {
            println!("{} {}", item.fields.title, item.fields.done);
        }
    }
    Ok(())
}
```

Fields are anything that `serde` can write as an object: a type of your own, or `json!({ … })`. `Object` reads a document whatever is in it.

**Calls wait** for the disk or the network, and none needs an async runtime. `Tenant` and `Database` are handles that are cheap to clone and
work on all threads. In an async program, or one with a window, do the work on another thread, and let a closure tell you about changes. It
is called on the thread that writes, so it must not use the database itself:

```rust
let changed = Arc::new(tokio::sync::Notify::new());
let wake = changed.clone();
let subscription = list.on_query_change(field("done").eq(false), move || wake.notify_one())?;   // as long as this exists
loop {
    let list = list.clone();
    let open = tokio::task::spawn_blocking(move || list.query::<Item>(field("done").eq(false))).await.unwrap()?;
    show_items(open);
    changed.notified().await;
}
```

The *label* is what people read; only members can. The *id* of the tenant, `team.id`, is made by the SDK and is unique, so two teams may
have the same label. The *name* is the person with their organization, short as here or as `cn=Anna Smith/o=Acme`. It cannot be left out,
because rules can apply to a whole organization, `*/o=Acme`. An app for families can put its own word there. You can pass both forms, and get
the long one back.

> **Which password?** In a program for people, ask for it at the start, as the example does, or keep a random one in the keychain of the
> system. A server gets it from wherever it has its other secrets. [What the password does](#the-password), and how to change it, is at the end.

## Now with a second person

You need a MindooDB server. It passes on encrypted entries and cannot read them. There are two ways to one:

- **To test, take ours:** `https://demo-server1.mindoodb.com` is open for developers. Everybody may put a tenant on it, without an account. Use it
  for test data only, which may be deleted.
- **Your own:** [Install a MindooDB server](https://github.com/klehmann/mindoodb-rs/blob/main/README-server.md) tells how, on your computer or on the
  internet. Setting one up makes an identity file for its administrator, with a password: [where it is and what it is
  for](https://github.com/klehmann/mindoodb-rs/blob/main/README-server.md#put-a-tenant-on-the-server). `publish` takes the content of that file as text, not its path. Keep both out of the apps that you give to others: whoever has them can put tenants on your server.

**1. Anna, who founded the tenant, puts it on the server and makes a link.** She sends it as she likes, or shows it as a QR code. This one
is for everybody. With `person`, such as `Ben Miller/Acme`, a link is only for that person.

```rust
team.publish("https://db.example.com", Some((&identity_file, &identity_password)))?;
let link = team.invite(None, 7, None)?;                                       // good for 7 days
```

On the demo server, `publish` needs only the address:

```rust
team.publish("https://demo-server1.mindoodb.com", None)?;
```

`invite` returns the part of the link that belongs behind the `#`. Put the address of your app or website in front of it, for example
`https://example.com/join#` and then the text: browsers do not send what is behind the `#` to the website. A QR code can hold the text alone.
`ask_to_join` takes both.

**2. Ben asks to join.** His app makes his keys, which never leave his phone, and shows a short code.

```rust
let code = Tenant::ask_to_join(&directory, &link, "Ben Miller/Acme", &password, "Ben's phone")?;
```

**3. Anna compares the code with Ben, by phone or across the table, and lets him in.** Then she knows that it is really him, and not
somebody who found the link. A request that came through a link for one person has `is_proven`, and there is nothing to compare.

```rust
for request in team.join_requests()? {
    println!("{} {} {}", request.name, request.device, request.code);
    team.decide_request(&request, true)?;
}
```

**4. Ben gets in.** `enter` returns nothing until Anna has let him in, so ask again every 15 seconds while he waits, and when he opens the
app. More often is of no use: a server answers an address only a few times in a minute, and devices behind one address on the internet share
that. `Tenant::seconds_to_wait` says how long it wants to be left alone, if it does: until then `enter` returns nothing even if Ben is in.

```rust
if let Some(team) = Tenant::enter(&directory, &password, None)? {
    team.sync(&["shopping"])?;
}
```

While he waits, `Tenant::exists` is false and `Tenant::waiting_code` returns his code, also after the app was closed. So look at both when the
app starts, before it offers to found a tenant or to join one. If Anna says no, Ben's app does not learn of it: `enter` goes on returning
nothing. Tell him to ask her, and let him ask to join again.

### Another device of your own

Anna adds her tablet herself. No administrator is needed and no link: the tablet makes its own keys and shows a text, and her phone, which
is in already, vouches for it. The phone also gives it her personal key, encrypted for the tablet, so it can read everything at once.

**1. The tablet asks**, under **the same name**. The text has only public keys in it. Show it as a QR code, or let her send it to herself.

```rust
let request = Tenant::request_to_join(&directory, "Anna Smith/Acme", &password, "Anna's tablet")?;
```

**2. The phone takes it**, best with its camera from the screen of the tablet. If the text came another way, compare the code first: whoever
has the device that is added can read all that Anna can.

```rust
let device = phone.read_request(&request)?;
if user_confirmed(&device.device, &device.code) {
    phone.add_own_device(&request)?;                                    // the tablet shows Tenant::waiting_code(&directory)
}
```

**3. The tablet gets in**, with nothing but the address of the server, which knows by now which tenant the tablet belongs to.

```rust
let tablet = Tenant::enter(&directory, &password, Some("https://db.example.com"))?;
```

The tablet can add the next device in turn. `own_devices` lists those that were added like this, and one can be removed: from the next sync
on it gets nothing any more, and what it has it keeps. **If it was stolen, the administrator has to remove it**, because it can add devices
itself, and can have the tenant deleted from it. Then have the person look at the devices that are left: a thief may have added some, which
stay until they are removed as well. For an administrator it says at each one in `administration.members` who added it.
The [contacts and the sheet for recovery](#when-all-devices-are-lost) are in the list too, as "Rescue device" and "Paper rescue device": if one
of these is removed, that way back is gone.

```rust
if let Some(tablet) = phone.own_devices()?.iter().find(|d| d.label == "Anna's tablet") {
    phone.remove_own_device(tablet)?;
}
phone.sync(&[])?;
```

**When the administrator has a tenant deleted from a device**, for example in Haven with *Wipe tenant data on next connect*, the next `sync`
there deletes it, with everything that was not sent yet, and fails. From then on `Tenant::exists` is false: close the tenant and start as on
a new device. A device that never connects again keeps what it has.

Everybody who was let in with one of these packages may do that, and so may whoever founded the tenant. An administrator with another
program can let somebody in without this right. Then `can_add_devices` is false, and the device needs the administrator, as follows.

### An administrator with more than one device

Whoever founds the tenant has the administrator's key, and only on that device. If it is lost, nobody can let people in any more, and if it
is stolen, the thief is administrator. With a second device you can do better: `share` splits the key, so that each device has a part and
**any two of them open it together**. It also returns a sheet to print, which stands in for the second device.

**This never happens by itself.** Your app has to call `share`, and the best moment is right after the founder's second device was added.
With only one device it fails: add one first.

```rust
let sheet = phone.admin_key().share()?;
print_page(&sheet.code);   // best as a QR code. Nobody can show it again
```

From then on, whatever only an administrator can do fails until the key is open. The app asks for it, with a reason, and it is open for
five minutes once the person has agreed on another device:

```rust
// Waits while the other device does what follows, for at most ten minutes.
if tablet.admin_key().ask_and_wait("Let Ben in", Duration::from_secs(600))?.access == AdminAccess::Open {
    tablet.administration().add_to_group("Editors", &["Ben Miller/Acme"])?;
}

// On the phone, after a sync. Show the reason, and let the person decide:
for request in phone.admin_key().requests()? {
    phone.admin_key().answer(&request, user_confirmed(&request.device, &request.reason))?;
}
```

- **The other device has to look for requests.** Let your app do that after each `sync`, and `sync` whenever
  [the server has something new](#sync-and-how-far-it-is). While both apps are open, the answer is there within about a second after the person has agreed.
- **`ask_and_wait` syncs by itself** and ends with `open`, with `refused` if the person said no, or with `asked` if nobody answered in time. A request
  is good for ten minutes, and so long it waits, unless you name a shorter time. If the key is open or whole already, it returns at once. `ask` does not wait: then look at `state` after each `sync`.
- `is_admin` stays true while the key is locked.
- **Without the other device**, `admin_key.open` takes the code of the sheet. Alone it opens nothing: it needs a device of the person.
- **A device that is added while the key is open** gets a part too. One that is added while it is locked gets none: open the key and call
  `share` again, with a new sheet. `admin_key.state` lists the `devices` with a part, so your app can remind the person.
- **Keep the sheet away from the devices**, not in the same bag. Whoever has one of the devices with its password, and the sheet, is
  administrator.
- **An administrator needs two sheets.** This one opens the administrator's key, but it does not bring back the data. The one of
  `recovery.create_sheet` brings back the data, but not the administrator's key. After all devices were lost, the person first enters a new
  device with the recovery sheet, and then opens the administrator's key there with the other one.

**After a device was lost**, the person does this on one that is left. Let your app lead through it:

1. Open the administrator's key, with another device or the sheet.
2. Look at the person's own `devices` in `administration.members`. `added_by` names the device that added one. Remove the lost device with
   `administration.remove_member` and its `device`, and so every device that the person does not know: a thief may have added some.
3. Call `share` again, and print the new sheet. If a device that was removed had added some of those that are left, `share` fails and wants
   to be told: pass the `devices` that shall have a part. That can also concern a device that came back by a recovery.
4. Destroy the earlier sheet, and print a new one with `recovery.create_sheet` as well. The earlier recovery sheet is worthless from then on.

It is still the same key: somebody who has the lost device, its password and an earlier sheet of `share`, or two lost devices, can open it.

### When all devices are lost

What a person has is encrypted with keys that only their devices have, so nobody can bring them back afterwards, not even the
administrator. A second device is the best protection. These two work without one, and the person has to choose them in time.

**People they trust.** Any two of them together bring the person back. They could also act as the person if they agreed to, so it should be
people who would not:

```rust
anna.recovery().set_contacts(&["Ben Miller/Acme", "Cleo Jones/Acme", "Dora Lee/Acme"])?;
```

When Anna has lost her phone, she calls two of them. Each makes a text to send her and a password to tell her on the phone, and her new
device takes both:

```rust
// Ben, and Cleo the same way:
let help = ben.recovery().help("Anna Smith/Acme")?;

// Anna:
let help = [Help { text: text_of_ben, password: password_of_ben }, Help { text: text_of_cleo, password: password_of_cleo }];
let back = Tenant::recover(&directory, &password, "Anna's new phone", &help, None)?;
```

She has all her data again, and what the two gave her is worthless from then on. If `recover` returns nothing, the server wants to be left
alone for a moment: call it again with the same values, a minute later.

**A sheet of paper** with a password that only the person knows. `recovery.create_sheet` takes the password and returns the text to print, and
`Tenant::recover` takes it as the only `help`. It works more than once, and a new sheet makes the earlier one worthless.

`recovery.protection()` says what a person has of all this, which is a good reason to remind them: `is_protected` is false as long as losing
this device would lose everything. **An administrator needs a second sheet**: the administrator's key is not part of this one. That is what
`admin_key.share` is for.

### Without a link, or with the administrator's help

The text of `request_to_join` works for other people too: the administrator reads it with `read_request` and decides about it as in step 3
above, and the device enters with the address of the server. If a request names the administrator's own person, `is_own_name` is true, and
`add_own_device` is the better answer.

```rust
// Ben: makes his keys. The text has only public keys in it, and goes to Anna.
let text = Tenant::request_to_join(&directory, "Ben Miller/Acme", &password, "Ben's phone")?;

// Anna, who founded the tenant:
let request = team.read_request(&text)?;
if user_confirmed(&request.device, &request.code) {
    team.decide_request(&request, true)?;
}

// Ben, once she did:
let bens = Tenant::enter(&directory, &password, Some("https://db.example.com"))?;
```

An administrator can let a second device of Anna in like this, or by a link that she follows under the same name. But nobody other than
Anna can give it her personal key, not even the administrator. So one of her other devices has to approve it.

```rust
// On the tablet, after `enter`: what was encrypted for Anna cannot be read yet.
if !tablet.is_approved()? {
    show(&tablet.device_code());
}

// On the phone:
phone.sync(&[])?;
for device in phone.waiting_devices()? {
    if user_confirmed(&device.label, &device.code) {
        phone.decide_device(&device, true)?;
    }
}
phone.sync(&[])?;                                                       // and then on the tablet
```

### Groups, rights, and people who leave

`administration` has who is in the tenant and what they may do. Everybody in it can read that, only an administrator can change it. As with
all other changes, others get it with the next `sync` on both sides, so it also works without a connection.

A new tenant has no limits: everybody may do everything. With `set_access` you say what people may do where no rule says otherwise, and only
from then on rules count. In this example everybody can read and write notes, but only editors, and whoever wrote a note, can change it:

```rust
let administration = team.administration();
administration.add_to_group("Editors", &["Ben Miller/Acme"])?;
administration.set_access(&Access { change: false, delete: false, ..Access::ALL }, None)?;
administration.set_rule(&AccessRule {
    groups: vec!["Editors".into()],
    author: true,
    ..AccessRule::allow(AccessOperation::Change, "notes")
})?;
team.sync(&[])?;

// On every device: is the button there?
if team.database("notes").can(AccessOperation::Change, Some(&note.id), None::<&Object>)? {
    show_edit_button();
}
```

- A rule can name people, groups, everybody, administrators and the author of a document. `*/Acme` means all whose name ends like that. Groups
  can have other groups as members.
- If a rule that allows and one that forbids both fit, the one that forbids wins.
- `set_access` for one database replaces what counts for all others. `clear_access` takes that back, and without a database it ends all limits.
- With `read_others: false` people only see the documents that they created. The server does not give out the others then.
- With `conditions` a rule is only about some documents, such as `{ "key": "status", "op": "equals", "value": "open" }`. The server cannot read
  documents, so it lets such a change pass, and the devices of the others ignore it if the rule does not allow it.

When somebody leaves, or a device is lost:

```rust
administration.remove_member("Ben Miller/Acme", None, true)?;           // or only one: Some(&member.devices[0].id)
team.sync(&[])?;
```

From then on the device gets nothing any more, and nothing new from it counts. What Ben wrote before stays. With `wipe` the device deletes the
tenant when it connects next, and its `sync` fails with a message that says so. A device that never connects again keeps what it has.
`members()` shows both for each device, also for those that people took back themselves, and `cancel_wipe` changes your mind.

### Several administrators

Whoever founded the tenant can make other people administrators, each at one device with a key of its own. They can do all that the founder
can, but not make others administrators or decide which servers are trusted. Ben asks, and Anna gives it to him:

```rust
let request = ben.administration().request_to_be_admin("Ben's laptop", &password)?;

let asked = anna.administration().read_admin_request(&request)?;         // asked.code: the same as on Ben's screen?
anna.administration().add_admin(&request, None)?;
anna.sync(&[])?;                                                        // and then Ben

if let Some(admin) = anna.administration().admins()?.first() {
    anna.administration().end_admin(admin, Some(last_day))?;             // None: at once
}
```

What somebody did as administrator stays when their time is over. `resume_admin` gives it back. This is not
[the same key at several devices](#an-administrator-with-more-than-one-device), which is for the founder alone.

### What administrators can do besides

|  |  |
| --- | --- |
| erase documents everywhere | `purge("notes", &ids, None)` |
| allow only some databases | `set_allowed_databases(Some(&["notes"]))` |
| trust another server | `trust_server(url)` |

- **`purge` is for good.** `delete` leaves the history, so that `undelete` works. `purge` erases documents with their history and files, here
  at once, and on the server and all other devices with their next sync. Nothing brings them back. `purges` has what was erased.
- **Allowed databases.** Without a list, everybody can start a database by writing to it. With one, everybody, also administrators, can only
  open and sync those.
- **Trusted servers** are those whose word counts for when something was written, see
  [`confirmed`](#as-it-was-and-at-the-same-time). `publish` adds the server of the tenant.

### Apps, databases and services for people

`provisioning` has what administrators decide for the programs of the others. MindooDB Haven follows it, and your program can, too. Here all
in the group Sales get a database without looking for it:

```rust
let sales = Audience { groups: vec!["Sales".into()], ..Audience::default() };
let setup = SyncSetup { databases: vec!["customers".into()], audience: sales, ..SyncSetup::new("sales") };
team.provisioning().publish_sync_setup(&setup)?;

// At the start, on every device:
let mine = team.provisioning().my_databases()?;
team.sync(&mine.iter().map(|d| d.database.as_str()).collect::<Vec<_>>())?;
```

`publish_app` and `my_apps` do the same for apps, `set_service` and `service` for language models, calls and event pages. No server enforces
any of this: use [rights](#groups-rights-and-people-who-leave) for what people must not see or do.

### Sync, and how far it is

Call `sync` when the app starts, when it comes to the front, and when the server says that there is something new. The first sync of
a new device can take a while, so show it. Documents come before files, and what has arrived is on the screen at once, because `observe`
sees it.

```rust
let result = team.sync_with_progress(&["shopping"], |progress| show_progress(progress.fraction))?;

// As long as `news` exists. The closure runs on a thread of its own, where it may wait.
let own = team.clone();
let news = team.on_server_change(move || {
    if let Err(e) = own.sync(&[]) {
        eprintln!("{e}");
    }
})?;
```

To stop it, call `team.cancel_sync()` on another thread, or in the closure for the progress.
If the connection breaks or the app is closed, nothing is lost: the next sync goes on from there.

- **There is no sync in the background.** Changes stay on the device until you call `sync`.
- **Name a database on a new device.** `sync` without names takes the databases that this device has already.
- **Before `publish` there is no server:** `server` returns nothing, `sync` fails, and listening to the server ends with an error. So begin to
  listen when the tenant is on a server. `publish` also sends the documents that are there already.
- **`refused`** in the result says how many changes the server did not take, because the person may not make them.

### When something goes wrong

Everything that fails has a text for people and a **kind** for your program: ask for the password again, wait, or say that there is no
connection. Do not compare the text; it can change.

```rust
use mindoodb::ErrorKind;

let (mut offline, mut wait) = (false, None);
if let Err(e) = team.sync(&[]) {
    match e.kind() {
        ErrorKind::Network | ErrorKind::Server => offline = true, // try again later
        ErrorKind::RateLimited => wait = e.retry_after(),         // if the server said how long
        ErrorKind::NotMember | ErrorKind::Revoked => show_no_access(),
        _ => eprintln!("{e}"),
    }
}
```

| Kind | What happened | What a program can do |
|---|---|---|
| `wrong_password` | It does not open this tenant, the administrator's key or the sheet. | Ask again. |
| `no_server` | No server is set or named. | `publish` first, or go on without. |
| `network` | The server or the other device cannot be reached, or the connection broke. | Try again later. |
| `server` | The server failed or answered something unexpected. | Try again later. |
| `rate_limited` | The server wants to be left alone for a while. | Wait, as long as it says. |
| `access_denied` | The rules of the tenant do not allow it. | Say so. |
| `not_member` | The server does not know this device, or not any more. | Treat it like `revoked`. |
| `revoked` | An administrator took the access away. | Say so, and offer to delete the tenant here. |
| `wiped` | An administrator had the tenant deleted from this device. | Go back to the start. |
| `only_here` | Deleting would lose changes that are only on this device. | Sync first, or ask. |
| `not_found`, `deleted` | There is no such document, or not any more. | Leave the page. |
| `not_here_yet` | Something it needs has not been synced yet. | Sync, then try again. |
| `too_large` | Too large for this device or for the server. | Say so. |
| `update_needed` | A newer version of the app wrote the data. | Ask for an update. |
| `damaged`, `storage` | A file is damaged, or cannot be read or written: the disk may be full. | Say so. |
| `link_refused` | An invitation or a link is not good any more, or the PIN is wrong. | Ask for the PIN again, or for a new link. |
| `recovery_refused` | Coming back does not work with what is there. | Show the text. |
| `invalid` | The call is wrong, such as a query or a formula. | Correct your program. |
| `bug` | A mistake in MindooDB. The text names the place. | Please report it. |
| `other` | Anything else. | Show the text. |

In code these names begin with a capital letter: `ErrorKind.WrongPassword`.
- **There may be more kinds in later versions**, so always have a branch for the rest.
- **A wrong PIN** of a guest's link says how many more may be wrong, and whether the link is locked now: `attempts_left`, `is_locked`.

### Without a server, from device to device

Devices of a tenant can also sync with each other: in the same Wi-Fi without any internet, and over the internet by a direct
connection. A browser can only do the second. Nobody has to type an address. The devices have to know each other from one earlier sync with the server; after that they
do not need it any more.

```rust
team.start_direct("Anna's laptop", Reach::Everywhere)?;
for device in team.devices()?.iter().filter(|d| d.is_nearby) {
    team.sync_with(device, &["shopping"], |_| ())?;
}
```

The rules of the tenant hold here too: a device only hands out what the other person may read, and only takes what they may write.
By default, name servers and relays of n0 help devices to find each other over the internet; they see which ones, but no content.
With the reach `network` nothing leaves the network. The other device must have the app open: phones stop apps in the background.
The firewall of the computer may ask whether the program may accept connections.

### Messages that nobody keeps

"Anna is typing", who looks at which document, where somebody's cursor is: this matters now and not in a minute. As a document it would stay
in the history for good. So every database has a channel for it. The server passes a message on to whoever listens right now, encrypted like
the documents, and no device keeps it.

```rust
let live = team.database("chat").live();
live.send("typing", json!({ "room": "lobby" }))?;

// As long as `listening` exists. The closure runs on a thread of its own.
let listening = live.on_message(|message| {
    if message.kind == "typing" {
        println!("{} is typing in {}", message.from, message.data["room"]);
    }
})?;
```

- **`kind` is a word of yours**, up to 64 characters. `data` is anything that JSON can have, up to about 8000 bytes, or nothing.
- **`from` can be trusted.** The device of the sender signs each message, and those that do not fit are left out.
- **Only who is there gets it.** Nothing is sent again after the connection broke, and a message that is older than a minute is dropped. What must
  arrive belongs in a document. If somebody just came, let the others say again what they need to know.
- **It goes to all who use the database**, also to other devices of the same person, but not back to the app that sent it.
- **Send seldom.** The server takes 40 messages in ten seconds from each device, and `send` fails after that, as it does without a connection. For "is typing"
  every three seconds is enough: the others hide it when nothing came for five.
- **It needs the server.** Devices that are connected directly do not pass on these messages.
- **For some people only,** name [a key](#a-key-for-a-group-of-documents) by `with_key`. Whoever listens without it hears nothing of these messages.

## What else is in it

|  |  |
| --- | --- |
| read one document | `document::<Item>(id)` |
| delete one, and get it back | `delete(id)`, `undelete(id)` |
| count, add up, find the smallest | `aggregate(query)` |

And in the sections below: [find words](#words), [find what means the same](#near-in-meaning), [find places](#near-on-the-map),
[categories with totals](#categories-and-totals), also
[across tenants](#across-tenants), [join documents](#documents-that-belong-together),
[the history of a document](#history), [try out changes](#drafts),
[documents only for some people](#only-for-some-people), [links for guests](#links-for-guests),
[copies](#copies-and-documents-in-a-file),
[earlier states and conflicts](#as-it-was-and-at-the-same-time), [attach files](#files-that-travel-with-your-documents),
[where the data is, and in which format](#your-data-on-the-device), [another password](#the-password).

### Write, read, change, delete

A database is there as soon as something is written to it. `update` sets the fields it names and leaves the others alone. Something inside
of an object, a list or a text is better changed with [`edit`](#values-that-merge). `document` returns the fields themselves, while the rows
of a query have an `id` and the `fields`. `change_all` changes many documents in one go. It writes them in parts of up to 200, in the given
order; if one fails, nothing of its part is written. It returns which documents it changed, and which it skipped because they are missing,
deleted or not readable here. `undelete_all` brings many deleted documents back in the same way; there it skips what is not deleted.

```rust
let notes = team.database("notes");
let id = notes.create(&json!({ "title": "Milk", "done": false }))?;

let note = notes.document::<Object>(&id)?;                              // None if there is no such document
println!("{:?}", note.and_then(|n| n.get("title").cloned()));

notes.update(&id, &json!({ "done": true }))?;
notes.change_all(&[(&id, json!({ "set": { "done": false } }))])?;        // many at once, much faster
notes.delete(&id)?;
notes.undelete(&id)?;                                                   // it was only marked as deleted
notes.undelete_all(&[&id])?;                                            // many at once
```

### Which documents

```rust
let query = Query::from(field("likes").gt(10) & field("title").contains("sea")).sort(Sort::descending("likes")).limit(20);
let films = db.query::<Film>(&query)?;
let all = db.query::<Film>(())?;                                        // `()` is no condition, a filter alone is fine too
```

`observe` takes the same and goes on after every change.

Fields inside of others, such as `address.city`, are named once at each start, and so are indexes, which make queries fast in databases with
very many documents:

```rust
db.enable_queries(&["address.city"], &[&["state", "date"]])?;
```

Whatever else [the queries of MindooDB](https://github.com/klehmann/MindooDB/blob/main/docs/adhoc-queries.md) can do, `query` takes as JSON.

#### Several kinds in one database

Many apps keep all kinds of documents in one database and have a field that says which kind it is. If the id says it as well, a query for
one kind does not look at the others at all:

```rust
let person = Creating { id_prefix: Some("person"), ..Default::default() };
let id = db.create_with(&json!({ "name": "Ada" }), &person)?;           // person_01J…
let people = db.query::<Object>(Query::from(field("country").eq("DE")).id_prefix("person"))?;
```

It has small letters and digits, a letter first, and at most ten of them. A document keeps its id, so this is a decision for when it is
created.

### Count and add up

Without a list: how many there are of each kind, with the sum, average, smallest or largest of a field.

```rust
let sales = team.database("orders").aggregate(&json!({
    "groupBy": ["region"],
    "totals": { "revenue": { "op": "sum", "field": "amount" }, "average": { "op": "avg", "field": "amount" } },
}))?;
for group in sales["groups"].as_array().into_iter().flatten() {
    println!("{} {} {}", group["key"], group["count"], group["totals"]);
}
```

### Words

A search index stays on the device and follows every change. Name the fields at each start. Beginnings of words are found too.

```rust
db.enable_search(&["title", "text"])?;
let hits = db.search("invoice", 50)?;                                   // ids, the best first
let open = db.query::<Item>(Query::from(field("open").eq(true)).text("invoice").sort(Sort::relevance()))?;
```

#### Words in files

A PDF or a scan can be found by its words, too. MindooDB does not read such files itself: the app does, once for each file, and the words stay
in the index of the device.

```rust
db.enable_search_with(&["title"], &[], true)?;
db.read_files(|file| match file.mime_type.as_str() {
    "application/pdf" => words_of_pdf(&db.read_file(&file.doc_id, &file.id)?).map(Some),
    _ => Ok(None),
})?;
let hits = db.search("invoice", 50)?;
```

`words_of_pdf` stands for a library of your choice.

Call it before searching or after a sync; without new files it does nothing. If reading a file fails, it comes again the next time.

### Categories and totals

A view sorts documents below categories and adds up: those of one database, of [several](#across-databases-and-after-a-change), or even
of [several tenants](#across-tenants). It shows a page at a time, also of a million documents. `toggled` has the categories
somebody opened.

```rust
let by_country = json!({ "columns": [
    { "name": "country", "isCategory": true, "sorting": "ascending" },
    { "name": "name", "sorting": "ascending" },
    { "name": "age", "totalMode": "sum" },
] });
let closed = people.view(&by_country, &ViewPage::default())?;           // France, Spain, with totals["age"]
let open = people.view(&by_country, &ViewPage { toggled: [closed.rows[1].entry()].into(), ..Default::default() })?;
```

#### What is in a row

A page has rows in the order of the screen. Each is a category or a document:

| | Category | Document |
|---|---|---|
| `is_category` | true | false |
| `value` | what it is called; none for documents without one | |
| `values` | its value and the totals, by the name of the column: sums, or averages with `totalMode: average` | the value of each column, by its name |
| `totals` | sums of everything below it, open or not | |
| `is_open`, `children`, `descendants` | whether it is open, what is directly below it, everything below it | |
| `level` | 0 at the top, for the indent | the same |
| `place` | such as `2.1`: the first below the second | the same |
| `id`, `origin` | for `toggled`, as `entry` | the id of the document and its database |

```rust
let page = people.view(&by_country, &ViewPage { open_levels: 1, ..Default::default() })?;
for row in &page.rows {
    let indent = "  ".repeat(row.level);
    if row.is_category {
        let sign = if row.is_open { "v" } else { ">" };
        println!("{indent} {sign} {} {} {}", row.value.as_str().unwrap_or("(none)"), row.children, row.totals["age"]);
    } else {
        println!("{indent} {} {}", row.values["name"], row.values["age"]);
    }
}
```

A date is a text such as `2026-01-31T00:00:00.000Z`. A field with several values files the document below each of them, so its `id` can
come more than once, while `place` cannot.

#### Open, close, and the next page

Keep the `entry` of each category that somebody opens in a set, and give it as `toggled`. Categories keep theirs when other documents
come and go. `all_open` turns it around: everything is open but those in the set. `open_levels: 1` opens the first level, whatever is in it.

```rust
let mut toggled = HashSet::<EntryId>::new();
let mut tap = |row: &ViewRow| {
    if !toggled.remove(&row.entry()) {
        toggled.insert(row.entry());
    }
};
tap(&row);

let mut page = ViewPage { toggled, count: 100, ..Default::default() };
let first = people.view(&by_country, &page)?;
if first.next.is_some() {
    page.after = first.next;
    let second = people.view(&by_country, &page)?;
}
```

A page has at most 1,000 rows. `next` is a place, so rows can move over the edge of a page if something changes between two calls. For a
list on the screen it is easier to observe one page and make its `count` larger as somebody scrolls.

#### Find a category, a key, a part

These choose among what is directly below `category`, or at the top: categories by their value, documents by the first sorted column.
Texts compare without case and accents.

```rust
let spain = Some("Spain".to_string());
// Only what is below Spain, and the category itself, with its totals:
let below = people.view(&by_country, &ViewPage { category: spain.clone(), ..Default::default() })?;
let row = people.view(&by_country, &ViewPage { key: Some("Spain".into()), ..Default::default() })?.rows.into_iter().next();

let ada = people.view(&by_country, &ViewPage { category: spain.clone(), key: Some("Ada".into()), ..Default::default() })?.rows;
let a = people.view(&by_country, &ViewPage { category: spain, starts_with: Some("A".into()), ..Default::default() })?.rows;
let part = ViewPage { all_open: true, from: Some("F".into()), to: Some("J".into()), ..Default::default() };
let part = people.view(&by_country, &part)?.rows;
```

- Several category columns, or a value such as `Spain\Madrid`, make categories inside of others. `category` takes the whole way:
  `Spain\Madrid`. Numbers and dates are written as text there.
- Keys have the type of the column: a number for numbers, the text above for dates. A range has both ends in it, and one of them can be
  left out. Text that only starts like the end is behind it: a range to `J` leaves out `Japan`.
- If there is no such category or key, there are no rows, and no error. So a list on the screen may wait for one.
- Pages, open categories and `observe_view` work in a part as in the whole view.

#### Only some documents

`ids` shows these documents and the categories they are in, in the order of the view: what a search found, or what somebody marked.
Finding them does not read the rest of the view.

```rust
let found = people.search("tea", 200)?.into_iter().map(|hit| hit.id).collect();
let page = people.view(&by_country, &ViewPage { all_open: true, ids: Some(found), ..Default::default() })?;
```

Totals and `children` of the categories stay those of the whole view. If they should follow, put a `filter` or `text` into the design;
that makes a view of its own, so it is for conditions that stay and not for every list of ids.

#### Step by step through a view

`view` gives a page. A navigator goes through the view and remembers its place, what is open and what is selected: for the keys of a
keyboard, "previous" and "next" in an open document, reports, exports, or a selection over many pages.

```rust
let nav = people.navigate(&by_country, &Navigate::default())?;
nav.first()?;                                                           // France
nav.next()?;                                                            // the next row that somebody would see: Spain, as France is closed
nav.first_child()?;                                                     // into Spain, although it is closed
nav.next_sibling()?;                                                    // on the same level
let row = nav.parent()?;
if nav.next()?.is_none() {
    println!("the end, still at {:?}", row.map(|r| r.place));
}

nav.expand_all()?;
for row in nav.rows_backwards() {                                       // from the last row up
    println!("{}", row?.place);
}
let more = nav.read(20)?;                                               // the next 20 from where it is
```

Each step answers with the row it is at then, or with nothing if there is none. All that there is:

|  |  |
| --- | --- |
| Rows that are open, up and down | `first`, `last`, `next`, `previous`, `read`, `rows`, `rows_backwards` |
| By the tree, open or not | `parent`, `first_child`, `last_child`, `next_sibling`, `previous_sibling` |
| To a `place`, or only look | `go_to`; `current`, `row_at` |
| Without moving | `category`, `children`, `categories`, `documents`, `root` |
| Of documents: everywhere it is, in order, ids | `rows_of`, `sorted`, `document_ids`, `origins` |
| What is open | `expand`, `collapse`, `expand_all`, `collapse_all`, `expand_levels`, `expansion`, `set_expansion` |
| What is selected | `select`, `deselect`, `select_all`, `deselect_all`, `selection`, `set_selection`, `selected_rows`, `next_selected`, `previous_selected` |

`navigate` can be told to see less: `category` for what is below one, `only` for categories or for documents, `ids` for some documents
with their categories. For any other condition, put a `filter` into the design.

**Look up.** `path` is the way to a category, with a value for each level. Categories and documents are found by key, range or beginning,
as [above](#find-a-category-a-key-a-part), and only these rows are read:

```rust
if let Some(spain) = nav.category(&["Spain"])? {
    let all = nav.children(Some(&spain))?;
    let a = nav.documents(Some(&spain), &Children::Starting("A".into()))?;
    println!("{:?} {} {:?}", spain.path, all.len(), a.first().map(|row| &row.values));
}
let some = nav.categories(None, &Children::Between(Some("F".into()), Some("J".into())))?;
let ids = nav.document_ids("people")?;                                  // of all documents in the view
```

**Select.** What is selected stays so, whether it is open or not. "All but these three" is as small as "these three":

```rust
if let Some(row) = nav.current()? {
    nav.select_with_categories(&[row.entry()])?;
}
for row in nav.selected_rows() {
    let row = row?;
    if !row.is_category {
        println!("{}", row.id);
    }
}
let selection = nav.selection()?;                                       // for serde: keep it, and give it to set_selection
println!("{} {}", selection.all, selection.others.len());
```

**After a change** the navigator is the one thing that has an `update`: it shows new data when you say so, and stays at its row, even if
others came before it. If that row is gone, the next step goes on from there. `observe_view` or `observe` tells you when it is time.

```rust
let changed = nav.update()?;
println!("{} {} {:?}", changed.added, changed.removed, nav.current()?.map(|row| row.place));
```

**Several categories as one list.** `merge` puts the documents of some categories together, sorted by the columns as if they were in one.
A document that is in more than one of them comes once:

```rust
let both = people.merge(&by_country, &[vec!["Spain".into()], vec!["France".into()]], None)?;
let top = both.page(None, 50)?;
let rest = both.page(top.next.as_deref(), 50)?;
println!("{} of {}", rest.rows.len(), both.count()?);
```

All of this also works across databases and tenants, which come next.

#### Across databases, and after a change

`sources` names the databases, each with a `filter` of its own if need be. Without it, it is the database you ask. `origin` of a
row says which one it comes from.

```rust
let sales = json!({
    "columns": [
        { "name": "customer", "isCategory": true, "sorting": "ascending" },
        { "name": "date", "sorting": "descending" },
        { "name": "total", "totalMode": "sum" },
    ],
    "sources": [{ "db": "orders" }, { "db": "offers", "filter": "v.eq(v.field('state'), 'open')" }],
});
let all = ViewPage { all_open: true, ..Default::default() };
let page = team.database("orders").view(&sales, &all)?;
if let Some(row) = page.rows.iter().find(|row| !row.is_category) {
    let document = team.database(&row.origin).document::<Object>(&row.id)?;
}

team.database("offers").create(&json!({ "customer": "Acme", "state": "open", "total": 90 }))?;
let now = team.database("orders").view(&sales, &all)?;                  // has the new offer
```

**`view` needs no call to update it** (only a [navigator](#step-by-step-through-a-view) does). Every `view` first looks what changed in its databases since the last time, reads only these
documents, and then gives you the page. Who made the change does not matter: this app, a sync, or another device. The first call with a
new design reads all documents once. If nobody looks at a view, it costs nothing.

If the list is on the screen, let it follow by itself, as in the next section; that works for changes in any of the `sources`.

#### Across tenants

A source can also be in another tenant, such as another company of a group or a project with partners: one list with common categories
and totals, although each tenant has its own members, keys and server. No server puts it together, because none could read it. It happens
here, on a device whose user is in all of them.

Open the tenants in your app, and name them by their `id`. `origin` is a name of your choice for the rows:

```rust
let north = Tenant::open(&north_directory, &password)?;
let south = Tenant::open(&south_directory, &password)?;
let turnover = json!({
    "columns": [
        { "name": "customer", "isCategory": true, "sorting": "ascending" },
        { "name": "total", "totalMode": "sum" },
    ],
    "sources": [
        { "db": "orders", "origin": "north" },
        { "db": "orders", "tenant": south.id(), "origin": "south" },
    ],
});
let page = north.database("orders").view(&turnover, &ViewPage { all_open: true, ..Default::default() })?;
for row in page.rows.iter().filter(|row| !row.is_category) {
    let from = if row.origin == "south" { &south } else { &north };
    println!("{} {:?}", row.origin, from.database("orders").document::<Object>(&row.id)?);
}
```

- It is up to date like any view, and `observe_view` follows changes in all of the tenants. Each of them syncs by itself.
- Without `origin` it is `<id of the tenant>/<database>` for another tenant.
- If one of the tenants is not open, `view` says so with an error, and does not show a part as if it were everything.
- The index of the view is on the device with the data of the tenant that you ask, encrypted with its keys. It also has the columns
  of rows from the others. No other tenant and no server gets them.

### Lists that follow

`observe` tells about changes in every database that the query shows, also through `include` and `related`. `observe_view` does the same
for a page of a view. The index of a view stays on the device, encrypted: MindooDB finds it by the design, only reads what changed
since, and removes those that no one uses any more. It does not matter whether the user, a sync or another device made the change.

```rust
for page in people.observe_view(&by_country, ViewPage::default())? {    // on a thread of its own: it waits for the next change
    show_rows(page?.rows);
}
```

### Near in meaning

A model turns a text or a picture into a list of numbers, and similar ones into similar lists. Your app brings the model; MindooDB keeps
the numbers as a field of the document, encrypted and synced like the others, and finds the nearest. Filters and words count at the same
time.

```rust
db.create(&json!({ "title": "Sea", "year": 2024, "meaning": Vector(numbers) }))?;       // numbers: Vec<f32>
db.enable_search_with(&[], &["meaning"], false)?;
let found = db.query::<Film>(Query::from(field("year").gt(2020)).near(Near::new("meaning", &question, 10)))?;
```

`nearness` of a result is 1 for the same direction and 0 for nothing in common. On a Mac, 60,000 sentences with 512 numbers each take
14 ms. All documents need vectors of the same model; after a change of the model, write them again.

### Near on the map

A place is two numbers in degrees, in the fields `lat` and `lng`. A query finds what is around a point or on a part of the map, tells the
`distance` in meters, and has the closest first. Filters, words and vectors count at the same time, and it works offline.

```rust
let near = db.query::<Site>(Query::from(field("open").eq(true)).geo(Geo::around(52.52, 13.405, 5000.)).limit(20))?;
let on_map = db.query::<Site>(Query::new().geo(Geo::within(52.4, 13.2, 52.6, 13.6)))?;   // south, west, north, east
```

For tens of thousands of places, name an index of `lat` and `lng` at each start, as [above](#which-documents). Then this stays fast.

### Documents that belong together

An invoice has the id of its customer, and its lines have the id of the invoice. One query brings all of it, also from other databases
of the tenant, and `observe` follows changes in all of them.

```rust
let query = Query::from(field("type").eq("invoice")).with("include", json!({
    "customer": { "db": "customers", "cardinality": "one", "localKey": "customer" },
    "lines": { "cardinality": "many", "filter": "v.eq(v.field('invoice'), v.parentDocId())" },
}));
let found = team.database("invoices").query::<Invoice>(query)?;
println!("{}", found[0].includes["customer"]);                          // with docId and fields
```

`related` counts and adds up such documents without bringing them, and can ask for those that have none; see
[the queries of MindooDB](https://github.com/klehmann/MindooDB/blob/main/docs/adhoc-queries.md#questions-about-relations-the-related-clause).

### History

A document is the sum of its changes, and each is kept with who made it and when. That is what the history lists, and the next two
sections use the same changes: a document as it was after one of them, and a whole database as it was at a time.

```rust
// 50 at a time, the oldest first
let history = db.history(&id, 0, 50)?;
for change in &history.changes {
    println!("{} {} {}", change.date, change.by, change.kind);
}
if let Some(more) = history.next {
    let next = db.history(&id, more, 50)?;
}
```

The document as it was after a change, only to look at:

```rust
// change: the one somebody picked in the history
if let Some(before) = db.document_after::<Item>(&id, &change.id)? {
    println!("{}", before.title);
}
```

And back to it. That is one more change on top: fields and files read as they did then, what came in between stays in the history, and
the step back can be taken back the same way. A deleted document is there again.

```rust
db.restore(&id, &change.id)?;
```

### What changed since

For a search index of the system, statistics, or a program that is a member of the tenant and passes the data on to a server of yours.
Each changed document comes once and as it is now, also deleted ones.

```rust
let mut place = std::fs::read_to_string("place").ok();                  // None the first time: all documents
loop {
    let changed = db.changed_documents::<Film>(place.as_deref(), 200)?;
    for film in changed.docs {
        match film.fields {
            Some(fields) => save(&film.id, fields),
            None => remove(&film.id),
        }
    }
    std::fs::write("place", &changed.next)?;
    place = Some(changed.next);
    if !changed.more {
        break;
    }
}
```

A place is only good for the database on this device. `on_change` tells when it is time to look again.

### Drafts

Changes that stay on this device until somebody has looked at them: a form with several steps, what an assistant suggests, a large
clean-up. The databases of a draft show the live documents with these changes, also what arrives meanwhile, and take the same calls.

```rust
let draft = team.create_draft(Some("New prices"))?;
draft.database("products").update(&id, &json!({ "price": 12 }))?;
for database in draft.changes(None)? {
    println!("{}: {} changed", database.name, database.changed);
}
draft.commit(None, None)?;
```

`drafts()` has those that are still open, also after the app was closed.

### Only for some people

Who can read a database can read its documents. A document can have readers of its own instead. Everybody else, the administrator and the
server included, only sees that there is one:

```rust
let id = notes.create_for(&["Ben Miller/Acme"], &json!({ "title": "Salaries" }))?;
notes.add_readers(&id, &["Carla Jones/Acme"])?;
let people = notes.readers(&id)?;                                       // None for a document without readers of its own
```

Whoever creates it is always one of them, so `readers: []` is for this person alone. `remove_readers` keeps what comes from now on from
somebody; what they have, they keep. If all readers lose their keys for good, nobody can open the document again.

#### A key for a group of documents

With readers, each document has its own list. If the same people read many documents, give them a key, which has one list for all of them.
Only administrators can make one, but it stays closed even to them if they are not among the people:

```rust
team.keys().create("board", Some("The board"), None, &["Ben Miller/Acme"])?;
notes.create_with_key("board", &json!({ "title": "New office" }))?;
team.keys().set_for_database("minutes", Some("board"))?;                // for all new documents there
```

The person at this device always has it, too. `share` gives it to somebody else, who can then also read what was written before. `unshare`
takes it back: their devices delete it, and what the others write from then on has a new one. `set_for_database` needs limits, see
[`set_access`](#groups-rights-and-people-who-leave).

### Links for guests

Somebody who is not in the tenant can read one document, or hand some in, with a link and a PIN. An administrator allows it once:

```rust
team.guests().set_access(Some(&GuestAccess { max_days: 90, max_bytes: 25_000_000 }))?;
let options = GuestLinkOptions { name: "Anna Smith", pin: &pin, days: 14, limit: 5 };
let made = team.guests().create_read_link("reports", &id, &options)?;

// The guest, without a tenant:
let content = Guests::open(&made.link, &pin)?;
println!("{} {}", content.fields["title"], content.files.len());
```

- **The link has the key**, so the server cannot read what it hands out. Put it after the `#` of an address of yours: browsers do not send
  that part. Send the PIN another way.
- **A read link shows a copy** of the document and its files as they are now. Later changes do not get into it.
- **`create_upload_link`** is for the other direction. What guests hand in with `Guests.send` gets into a database whose name starts with
  `gfolders_`, readable only for you and the readers you name.
- **`usage`** asks the server how often a link was used, `revoke` ends it at once. After too many wrong PINs a link is locked until
  `set_pin`. The guest gets `GuestRefused` then, with the attempts that are left.

### Copies, and documents in a file

`copy` takes a document to another database, also to one of another tenant that is open in the app:

```rust
let archive = team.database("archive");
let copy = notes.copy(&id, &archive, &Copying::default())?;
notes.copy(&id, &archive, &Copying { keep_id: true, history: true, ..Default::default() })?;
```

Without options the copy is a new document as it is now. With its id and history it is the same document in another place: copying again
brings what is new. `export_documents` puts documents with their history and files into bytes to keep, and `import_documents` takes them in
again. They are not encrypted.

### As it was, and at the same time

`as_of` is the database at an earlier time, for all calls that read:

```rust
let yesterday = db.as_of(SystemTime::now() - Duration::from_secs(24 * 3600), false);
let then = yesterday.query::<Item>(field("open").eq(true))?;
```

Nothing can be written there. To bring something back, read it there and write it to the database of today:

```rust
if let Some(old) = yesterday.document::<Object>(&id)? {
    db.update(&id, &json!({ "title": old["title"] }))?;
}
```

It goes by the clocks of the devices. If somebody could gain from a wrong clock, say `confirmed`: then only what a server had received by
that time counts.

Texts and counters merge when two people change them at the same time. Of other values the document shows one, the same on all devices, and
`conflicts` has the rest:

```rust
for conflict in db.conflicts(&id)? {
    println!("{} {:?}", conflict.field, conflict.values);               // the one shown comes first
}
```

Setting the field again decides, and the conflict is gone.

### What agents did

A program that acts for somebody, such as an assistant with a language model, signs with the key of that person's device. `as_agent` is the
same database for it: everything written there says that an agent did it, also in a draft, and all members can see that.

```rust
// run_id: the same for one request
let agent = Agent { tool: Some("close_deal".into()), model: Some("large-1".into()), run_id: Some("7f3a".into()), ..Agent::new("mcp") };
let deals = team.database("deals");
deals.as_agent(&agent).update(&id, &json!({ "state": "won" }))?;

for change in deals.history(&id, 0, 50)?.changes {
    println!("{} {} {:?}", change.date, change.by, change.agent.and_then(|a| a.model));
}
```

These are short labels, never what somebody asked or what was written. They are what your program says about itself: the signature proves the
device, not the agent. `confirmed` says that the person agreed to this step before.

With a [history of fields](#what-fields-had-and-for-how-long), `agent_runs` lists what agents did in the whole database, one entry for each
request, with the documents and fields it changed:

```rust
let week = Timestamp::from(SystemTime::now() - Duration::from_secs(7 * 24 * 3600));
let page = team.database("deals").agent_runs(&AgentRunsQuery { range: Some((week, Timestamp::now())), ..Default::default() })?;
for run in page.runs {
    println!("{} {} {:?} {}", run.from, run.by, run.model, run.docs.len());                       // the last one first
}
```

### What fields had, and for how long

How long was a request open? Who set the price, and what was it in March? For such questions a database has a history index. It is set up
once, for all devices, and also knows what was written before:

```rust
team.database("deals").set_history_setup(Some(&HistorySetup::of(&["state", "amount"])))?;
```

`query_history` has the values, each with when it came and went and who set it. A time says which ones: all, those of a moment, or those of
a span.

```rust
let deals = team.database("deals");
let march = Timestamp::from(SystemTime::now() - Duration::from_secs(90 * 24 * 3600));
let query = HistoryQuery { time: HistoryTime::AsOf(march), filter: Some(field("amount").gt(1000)), ..Default::default() };
for row in deals.query_history(&query)?.rows {
    println!("{} {} {} {}", row.doc_id, row.value, row.valid_from, row.by);
}

let range = HistoryRange::new(march, Timestamp::now());
let times = deals.durations("state", &range)?;                          // total_ms, avg_ms, median_ms … for each state
let ways = deals.transitions("state", &range)?;                         // from "open" to "won": 12
let people = deals.change_stats(ChangesBy::Author, &range, None, None)?;            // who changed how much
let weeks = deals.trend(&TrendQuery { group_by: Some("state".into()), ..TrendQuery::new(range, Bucket::Week) })?;
```

Filters know only the fields of the setup, and count for the document at that time. The first question reads the whole database once, later
ones only what is new. Times are those of the devices; with `confirmed` in the setup they are those of the server, and what it has not received
yet is missing. Each answer has a `coverage`: `partial` says that there is something the index does not know, such as a time before it
begins.

### Every signed change, for a log

`scan_entries` gives what was written in the order it came to this device, without contents: who signed it, when, and when a server received
it. It is for a program that keeps a log or checks what happens. Keep `next`, and go on there the next time:

```rust
let mut place = std::fs::read_to_string("log-place").ok();
loop {
    let page = db.scan_entries(place.as_deref(), 200)?;
    for entry in &page.entries {
        println!("{} {} {} {} {:?}", entry.date, entry.kind, entry.doc_id, entry.by, entry.received_at);
    }
    std::fs::write("log-place", &page.next)?;
    place = Some(page.next);
    if !page.more {
        break;
    }
}
```

An entry without the time of a server comes again when it has one. To pass on the documents themselves, take
[what changed](#what-changed-since).

## Values that merge

Anna and Ben change the same document without a connection. What happens afterwards depends on the kind of value.

| | What several people do to it | For |
|---|---|---|
| Text, which is every string | comes together, letter by letter | titles, notes |
| Formatted text | the same, with its formatting | articles, messages |
| Atomic string | one of them wins as a whole | a status, an id, a color |
| Counter | adds up | likes, stock |
| Date, bytes, number, yes/no | one of them wins | |
| List, object | each entry for itself | |

**Use `edit` to change something inside of an object, a list or a text.** The table is about that. `update` replaces whole fields: if Anna and
Ben both give a new `cast`, a new list of `tags` or a new short title, one of the two versions is gone, without a word. It is right for a
date, a number, yes or no, and for a value that belongs together.

The type of the property says it:

```rust
#[derive(Serialize, Deserialize)]
struct Film {
    title: String,
    state: Atomic,                                                      // also Atomic<State> for an enum
    likes: Counter,
    released: Timestamp,
}
```

`edit` says what changed, not how the result looks. It takes several changes at once, and either all of them are saved or none:

```rust
films.edit(&id, |film| {
    film.add("likes", 1);
    film.append("tags", ["blue"]);
    film.set(json!(["cast", "lead"]), "Eva");
})?;
```

An editor reads a text, and gives back what it read along with the new text. So what others wrote in the meantime stays:

```rust
if let Some(seen) = films.text(&id, "notes")? {                         // .text, or .spans with formatting
    let new_text = editor(&seen.text);
    films.edit_since(&id, &seen, |film| _ = film.write("notes", &new_text))?;
}
```

## Files that travel with your documents

A photo, a recording or a PDF belongs to a document. It is encrypted like the document, works offline, and `sync()` brings it to the
other devices, too. There is no second storage to run, and no links that expire. A file can have any size: it is written and read in
pieces, and only a few MB of it are in memory.

|  |  |
| --- | --- |
| Add a file from disk | `add_file_from(doc, path, mime_type)` |
| Add what is in memory | `add_file(doc, name, mime_type, bytes)` |
| Add what comes piece by piece | `add_file_stream(doc, name, mime_type, reader)`, `write_file(…)` |
| Add more at the end | `append_to_file(doc, id, reader)` |
| Read all of it | `read_file(doc, id)` |
| Read here and there | `open_file(doc, id)?.read_at(start, count)` |
| Read piece by piece | `open_file(doc, id)?`, which has `Read` and `Seek` |

Bytes in the middle of a file cannot be replaced. Add the new version and remove the old one; the history of the document still has both.

### A photo

```rust
let id = trips.add_file_from(&trip, "tram.jpg", "image/jpeg")?;
let bytes = trips.read_file(&trip, &id)?;
trips.save_file(&trip, &id, "copy.jpg")?;                               // to the disk, not encrypted there
```

### A download, straight into the database

It never lies unencrypted on the disk. If the connection breaks, nothing of the file stays.

```rust
// `answer`: anything that can be read, here from a library for HTTP such as `ureq` or `reqwest::blocking`
trips.add_file_stream(&trip, "map.pdf", "application/pdf", answer)?;

// In an async program, piece by piece:
let file = trips.write_file(&trip, "map.pdf", "application/pdf")?;
while let Some(piece) = next_piece() {
    file.write(piece)?;                                                 // waits for the disk, so nothing piles up
}
let id = file.finish()?;
```

### A video that can be wound forward

The player asks for the bytes it needs, and only their pieces are decrypted. Nothing is unpacked to a temporary file.

```rust
let mut film = trips.open_file(&trip, &id)?;
film.seek(SeekFrom::Start(1_000_000))?;                                 // it has `Read` and `Seek`, for decoders and parsers
let mut buffer = [0; 4096];
let n = film.read(&mut buffer)?;

let part = film.read_at(range.start, range.end - range.start)?;         // for a request for a range, from several threads at once
```

### A recording that grows

```rust
let id = trips.add_file_stream(&trip, "track.gpx", "application/gpx+xml", std::io::empty())?;
trips.append_to_file(&trip, &id, points.as_bytes())?;
```

Each `append` is a change of the document, so collect a few seconds of it and not every line.

## Your data on the device

In short: SQLite files with SQLCipher, in a directory of your choice, with keys that the password opens.

### Where it is

Everything of a tenant is in the directory that you name in `create`, `open` or `ask_to_join`, and nowhere else. MindooDB has no place of its
own. Take one that belongs to your app and that the system does not clean up:
`~/Library/Application Support/<app>` on a Mac, `%APPDATA%\<app>` on Windows, `~/.local/share/<app>` or for a service `/var/lib/<app>` on
Linux. A disk of this computer, not one in the network. Only one process may use the directory at a time, with one `Tenant` object.

```text
team/
  account.json            the person's name and private keys, the address of the server
  keys.bag                the keys with which documents are encrypted
  data/<database>/
    docs/store.db         the documents, as a chain of changes
    attachments/store.db  files, in pieces; large ones beside it in blobs/
    *.cache               made from the documents: rows for queries, words, history
  data/views.cache        rows of views
```

A few smaller files come and go. A `.cache` can always be made again from the store.

### In which format

The files are [SQLite](https://sqlite.org), and encrypted with [SQLCipher](https://www.zetetic.net/sqlcipher/) (format 4, AES with 256
bits). Both are in the library; your app needs neither. What is in them is encrypted a second time: each document and file with AES-256-GCM
and a key of the tenant, as it goes to the server and to other people. So the server never gets a document it could read.

| File | Encrypted with |
|---|---|
| private keys in `account.json`, `keys.bag` | a key made from the password (PBKDF2 with SHA-256, 310,000 rounds, then AES-256-GCM) |
| `store.db`, `*.cache` | SQLCipher, with a key made from the person's private signing key on this device (HKDF) |
| `documents.cache` | plain SQLite, but each value in it with AES-256-GCM and a key made in the same way |
| documents and files in a store | the keys in `keys.bag` |

So the password opens the private keys, and these open everything else. Every device of a person has a signing key of its own, therefore
the files of one device are of no use on another.

Without the password somebody with the files still sees: the names of the databases, how large they are, ids of documents, the person's
name and the address of the server.

Leave the files to MindooDB. Another program that writes to them would break the chain of signed changes, and their layout may change with
a version.

`Tenant::choose_storage`, called before `create` or `ask_to_join`, can also keep the store without SQLCipher, as `Storage::Plain` or
`Storage::Files`, so that programs with the npm package
`mindoodb` can open it too. Documents and files are encrypted then as well, but their ids, times and
authors can be read.

### The password

```rust
team.change_password(&old, &another)?;
```

This takes a moment, however much data there is, because only `account.json` and `keys.bag` are written again. The tenant stays open. If the
app is ended in the middle of it, either the old or the new password is right, never neither.

- **It is only for this device.** Each device has its own password; the others and the server do not learn of the change.
- **It protects from now on.** The keys behind the password stay the same. Who has a copy of the files from before and the old password can
  still open that copy. It does not lock out a lost device either; an administrator has to
  [remove that device](#groups-rights-and-people-who-leave).
- **Nobody can reset it.** Without the password the data on this device is lost. If others have the tenant too, delete the directory and
  join again; another device of yours can [let this one in](#another-device-of-your-own). If this was the only device,
  everything is lost, also what is on a server, because nobody else has the keys.
- **When your app makes the password itself**, save the new one next to the old one first, then change it, then delete the old one. After a
  crash try both.
- **If you want people to type one**, ask for it at the start and give it to `open`, which fails if it is wrong. Better still, keep a random
  one in the keychain or keystore behind Face ID or a fingerprint.

### Backups, and deleting it

Copy the directory while no program uses it, so that all files are of the same moment. The copy needs the password. Do not go on with it
on a second computer at the same time: that one joins as [another device](#another-device-of-your-own).

What nobody synced is only here. If it matters, sync.

### Which databases are here, and deleting them

`databases` names the databases that this device has something of, each with the number of changes that are not on the server yet. The server
may have more. `delete_database` takes one off the device, to make room or because somebody no longer needs it here:

```rust
for database in team.databases()? {
    println!("{} {}", database.name, database.unsent);
}
team.delete_database("films", false)?;                                  // true: also what was not sent
```

- **Only this device forgets it.** The server and everybody else keep the database. To delete documents for everybody, use `delete`.
- **Its files go too**, and what [drafts](#drafts) changed in it.
- **It stays away.** `sync` leaves it out from then on, until you name it there or write to it.
- **Nothing is lost by accident.** With unsent changes it fails. Sync first, or say `unsent_too`. A change that the server refused in a
  sync no longer counts as unsent.
- `directory` and `userdirectory`, which say who belongs to the tenant, cannot be deleted alone and are not in the list.

`delete_from_device` deletes the whole tenant here, with the keys, for example when somebody signs out:

```rust
team.delete_from_device(false)?;                                        // true: anyway
```

Afterwards the device has to join again, as a new one. This fails, too, if there are unsent changes. It also fails on a device
that alone has the administrator's key, as the one that founded the tenant until `admin_key.share` was called: without the key nobody can let
others in any more. `anyway` deletes it all the same. Your own files in the directory stay.

If nobody knows the password any more, `Tenant::delete` takes the directory and needs none. It does not ask about unsent changes.
