//! What goes wrong or is good to know, for whoever runs the program. Keys, tokens and
//! passwords among the values are left out.
//!
//! `MINDOO_LOG_LEVEL` in the environment, or in the browser's local storage, says how much:
//! error, warn, info (the default), debug or trace.
use serde_json::Value;
use std::panic::Location;
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}
impl Level {
    /// `Info` for everything it does not know.
    pub fn parse(text: &str) -> Self {
        match text.trim().to_lowercase().as_str() {
            "error" => Self::Error,
            "warn" => Self::Warn,
            "debug" => Self::Debug,
            "trace" => Self::Trace,
            _ => Self::Info,
        }
    }
    /// The environment counts more than what is stored.
    pub fn choose(environment: Option<&str>, stored: Option<&str>) -> Self {
        environment.or(stored).filter(|t| !t.is_empty()).map_or(Self::Info, Self::parse)
    }
    pub fn of_process() -> Self {
        Self::choose(std::env::var(SETTING).ok().as_deref(), stored().as_deref())
    }
    pub fn name(self) -> &'static str {
        ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"][self as usize]
    }
}
const SETTING: &str = "MINDOO_LOG_LEVEL";

#[cfg(not(target_family = "wasm"))]
fn stored() -> Option<String> {
    None
}
/// Workers have no local storage.
#[cfg(target_family = "wasm")]
fn stored() -> Option<String> {
    web_sys::window()?.local_storage().ok()??.get_item(SETTING).ok()?
}

/// Where the lines go.
pub type Sink = dyn Fn(Level, &str) + Send + Sync;

#[cfg(not(target_family = "wasm"))]
fn console(_: Level, line: &str) {
    eprintln!("{line}");
}
#[cfg(target_family = "wasm")]
fn console(level: Level, line: &str) {
    use web_sys::console;
    let line = line.into();
    match level {
        Level::Error => console::error_1(&line),
        Level::Warn => console::warn_1(&line),
        Level::Info => console::info_1(&line),
        Level::Debug | Level::Trace => console::debug_1(&line),
    }
}

/// A value beside a message.
pub trait Loggable {
    fn text(&self, redacted: bool) -> String;
}
fn plain(text: &str, redacted: bool) -> String {
    if redacted {
        redact(text)
    } else {
        text.into()
    }
}
impl Loggable for str {
    fn text(&self, redacted: bool) -> String {
        plain(self, redacted)
    }
}
impl Loggable for &str {
    fn text(&self, redacted: bool) -> String {
        plain(self, redacted)
    }
}
impl Loggable for String {
    fn text(&self, redacted: bool) -> String {
        plain(self, redacted)
    }
}
impl Loggable for Value {
    fn text(&self, redacted: bool) -> String {
        if redacted { redact_json(self) } else { self.clone() }.to_string()
    }
}
/// With what led to it, each reason for itself.
impl Loggable for anyhow::Error {
    fn text(&self, redacted: bool) -> String {
        let lines = |text: String| match plain(&text, redacted) {
            // It goes over several lines.
            key if key.contains("REDACTED: Key") => key,
            _ => text.lines().map(|l| plain(l, redacted)).collect::<Vec<_>>().join("\n"),
        };
        self.chain().map(|e| lines(e.to_string())).collect::<Vec<_>>().join(": ")
    }
}

static PROCESS: OnceLock<Logger> = OnceLock::new();

#[derive(Clone)]
pub struct Logger {
    level: Level,
    context: String,
    redacts: bool,
    sink: Arc<Sink>,
}
impl Logger {
    pub fn new(level: Level, context: &str) -> Self {
        Self { level, context: context.into(), redacts: true, sink: Arc::new(console) }
    }
    /// The one of the program, with the level from its environment.
    pub fn of_process() -> &'static Self {
        PROCESS.get_or_init(|| Self::new(Level::of_process(), ""))
    }
    /// Makes this the one of the program, for an app with a log of its own. False if there
    /// is one already; do this first.
    pub fn for_process(self) -> bool {
        PROCESS.set(self).is_ok()
    }
    pub fn to(self, sink: impl Fn(Level, &str) + Send + Sync + 'static) -> Self {
        Self { sink: Arc::new(sink), ..self }
    }
    /// Writes keys and passwords as they are. For tests only.
    pub fn unredacted(self) -> Self {
        Self { redacts: false, ..self }
    }
    /// For a part of what this one is for.
    pub fn child(&self, context: &str) -> Self {
        let context = if self.context.is_empty() { context.into() } else { format!("{}.{context}", self.context) };
        Self { context, ..self.clone() }
    }
    pub fn is_enabled(&self, level: Level) -> bool {
        level <= self.level
    }
    #[track_caller]
    pub fn error(&self, message: &str, values: &[&dyn Loggable]) {
        self.write(Level::Error, message, values);
    }
    #[track_caller]
    pub fn warn(&self, message: &str, values: &[&dyn Loggable]) {
        self.write(Level::Warn, message, values);
    }
    #[track_caller]
    pub fn info(&self, message: &str, values: &[&dyn Loggable]) {
        self.write(Level::Info, message, values);
    }
    #[track_caller]
    pub fn debug(&self, message: &str, values: &[&dyn Loggable]) {
        self.write(Level::Debug, message, values);
    }
    #[track_caller]
    pub fn trace(&self, message: &str, values: &[&dyn Loggable]) {
        self.write(Level::Trace, message, values);
    }
    /// Errors and what is for developers come with the place in the program.
    #[track_caller]
    pub fn write(&self, level: Level, message: &str, values: &[&dyn Loggable]) {
        if !self.is_enabled(level) {
            return;
        }
        let mut line = format!("[{}]", level.name());
        if !self.context.is_empty() {
            line += &format!("[{}]", self.context);
        }
        for part in std::iter::once(message.to_string()).chain(values.iter().map(|v| v.text(self.redacts))) {
            line.push(' ');
            line += &part;
        }
        if !matches!(level, Level::Warn | Level::Info) {
            let at = Location::caller();
            line += &format!("\n  at {}:{}", at.file(), at.line());
        }
        (self.sink)(level, &line);
    }
}

/// Writes a line with the logger of the program: `log!(Warn, "tenant {id}: {e:#}")`.
#[macro_export]
macro_rules! log {
    ($level:ident, $($text:tt)*) => {
        $crate::log::Logger::of_process().write($crate::log::Level::$level, &format!($($text)*), &[])
    };
}

/// The text, or what it is instead if nobody should read it.
pub fn redact(text: &str) -> String {
    let small = text.to_lowercase();
    let why = if text.contains("BEGIN") && text.contains("KEY") {
        "Key"
    } else if text.len() > 100 && has_token(text) {
        "Token"
    } else if text.len() > 200 && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) {
        "Encrypted Data"
    } else if text.len() < 100 && (small.contains("password") || small.contains("pwd")) {
        "Password"
    } else {
        return text.into();
    };
    format!("[REDACTED: {why}]")
}
/// Three long parts with dots between them.
fn has_token(text: &str) -> bool {
    let words = text.split(|c: char| !(c.is_ascii_alphanumeric() || "_-.".contains(c)));
    words.into_iter().any(|w| w.split('.').collect::<Vec<_>>().windows(3).any(|p| p.iter().all(|p| p.len() >= 10)))
}
/// All texts in it.
pub fn redact_json(v: &Value) -> Value {
    match v {
        Value::String(s) => redact(s).into(),
        Value::Array(a) => a.iter().map(redact_json).collect(),
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), redact_json(v))).collect(),
        v => v.clone(),
    }
}
