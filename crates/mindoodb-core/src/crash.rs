//! What a panic says to whoever has to find its cause. A binding passes only its message on, and `called Option::unwrap() on a
//! None value` alone helps nobody. So the place in the source is remembered here and put behind the message, and phones,
//! where nobody sees what a program prints, get both into their log.
//!
//! For the bindings. A program in Rust has a hook of its own, or the one of Rust, which prints the same.
use std::collections::VecDeque;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe, PanicHookInfo};
use std::sync::{Mutex, Once};

/// The last ones, for several threads can panic at the same time.
static PLACES: Mutex<VecDeque<(String, String)>> = Mutex::new(VecDeque::new());
const REMEMBERED: usize = 16;

/// From the first call on, places are remembered.
pub fn watch() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            noticed(info);
            before(info);
        }));
    });
}
fn noticed(info: &PanicHookInfo) {
    let (Some(message), Some(at)) = (info.payload_as_str(), info.location()) else { return };
    let place = format!("{}:{}", short(at.file()), at.line());
    say(&crate::log::redact(&format!("MindooDB panicked: {message} ({place})")));
    let mut places = PLACES.lock().unwrap_or_else(|e| e.into_inner());
    if places.len() == REMEMBERED {
        places.pop_front();
    }
    places.push_back((message.into(), place));
}
/// Where the source lies on the computer that built this says nothing.
fn short(file: &str) -> &str {
    let from_registry = file.split_once("/registry/src/").and_then(|(_, rest)| rest.split_once('/')).map(|(_, rest)| rest);
    from_registry
        .or_else(|| file.split_once("/library/").filter(|(before, _)| before.contains("rustc")).map(|(_, rest)| rest))
        .unwrap_or(file)
}

/// The message of a panic with its place, if it is known: `index out of bounds (crates/core/src/app/mod.rs:12)`.
pub fn with_place(message: &str) -> String {
    let places = PLACES.lock().unwrap_or_else(|e| e.into_inner());
    match places.iter().rev().find(|(m, _)| m == message) {
        Some((_, place)) => format!("{message} ({place})"),
        None => message.into(),
    }
}
/// The last one, for a browser: nothing catches a panic there.
pub fn last() -> Option<String> {
    PLACES.lock().unwrap_or_else(|e| e.into_inner()).back().map(|(message, place)| format!("{message} ({place})"))
}
/// A panic in `f` goes on with its place in the message.
pub fn placed<T>(f: impl FnOnce() -> T) -> T {
    watch();
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|cause| {
        let message = cause.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| cause.downcast_ref::<String>().cloned());
        resume_unwind(match message {
            Some(m) => Box::new(with_place(&m)),
            None => cause,
        })
    })
}

#[cfg(feature = "crash")]
#[inline(never)]
pub fn on_purpose(how: &str) {
    #[inline(never)]
    fn deeper(n: u64) -> u64 {
        std::hint::black_box([n; 64])[(n % 64) as usize] + deeper(std::hint::black_box(n + 1)) + 1
    }
    match how {
        // SAFETY: none. This is meant to crash, and is only compiled with the feature `crash`.
        "memory" => unsafe { std::ptr::write_volatile(std::hint::black_box(8 as *mut u64), 1) },
        "stack" => drop(std::hint::black_box(deeper(0))),
        _ => panic!("a panic on purpose"),
    }
}

#[cfg(target_os = "android")]
fn say(line: &str) {
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(priority: i32, tag: *const std::ffi::c_char, text: *const std::ffi::c_char) -> i32;
    }
    let Ok(line) = std::ffi::CString::new(line.replace('\0', " ")) else { return };
    // 6 is ERROR.
    // SAFETY: both texts end with a zero and live longer than the call.
    unsafe { __android_log_write(6, c"MindooDB".as_ptr(), line.as_ptr()) };
}
#[cfg(target_os = "ios")]
fn say(line: &str) {
    unsafe extern "C" {
        fn syslog(priority: i32, format: *const std::ffi::c_char, ...);
    }
    let Ok(line) = std::ffi::CString::new(line.replace('\0', " ")) else { return };
    // 3 is LOG_ERR.
    // SAFETY: the format takes exactly one text. Both end with a zero and live longer than the call.
    unsafe { syslog(3, c"%s".as_ptr(), line.as_ptr()) };
}
/// A worker ends with a panic, and all that the page would learn is `unreachable`.
#[cfg(target_family = "wasm")]
fn say(line: &str) {
    web_sys::console::error_1(&line.into());
}
/// The hook of Rust prints it.
#[cfg(not(any(target_os = "android", target_os = "ios", target_family = "wasm")))]
fn say(_: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn caught(f: impl FnOnce()) -> String {
        *catch_unwind(AssertUnwindSafe(|| placed(f))).unwrap_err().downcast().unwrap()
    }

    #[test]
    fn a_panic_names_its_place() {
        let place = format!("{}:{}", file!(), line!() + 1);
        assert_eq!(caught(|| panic!("no {}", "luck")), format!("no luck ({place})"));
        // Also one of Rust itself, at the line that called it, and only once however deep.
        let empty: Option<u8> = std::hint::black_box(None);
        let place = format!("{}:{}", file!(), line!() + 2);
        let bad = || {
            empty.unwrap();
        };
        assert_eq!(caught(|| placed(bad)), format!("called `Option::unwrap()` on a `None` value ({place})"));
    }
    #[test]
    fn panics_of_other_threads_do_not_get_mixed_up() {
        let all = (0..8).map(|i| std::thread::spawn(move || caught(|| if i % 2 == 0 { panic!("even") } else { panic!("odd {i}") })));
        for (i, said) in all.collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).enumerate() {
            let what = if i % 2 == 0 { "even".into() } else { format!("odd {i}") };
            assert!(said.starts_with(&format!("{what} (crates/core/src/crash.rs:")), "{said}");
        }
    }
    #[test]
    fn places_do_not_depend_on_who_built_it() {
        assert_eq!(short("/Users/anna/.cargo/registry/src/index.crates.io-1949/automerge-0.13.0/src/a.rs"), "automerge-0.13.0/src/a.rs");
        assert_eq!(short("/rustc/abc/library/core/src/option.rs"), "core/src/option.rs");
        assert_eq!(short("crates/core/src/lock.rs"), "crates/core/src/lock.rs");
    }
}
