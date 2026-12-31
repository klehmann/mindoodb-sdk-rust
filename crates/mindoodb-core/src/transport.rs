//! Blocking HTTP requests. Native code uses ureq; in the browser the core runs in a
//! dedicated worker, where synchronous XMLHttpRequest is allowed. That keeps one
//! blocking sync implementation for all platforms.
use crate::rpc::{self, Locator};
use crate::value::parse_iso;
use anyhow::Result;
use std::time::Duration;

pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    /// The header, for a server that is too busy.
    pub retry_after: Option<String>,
}
impl Answer {
    pub fn is_ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn wait(&self) -> Option<Duration> {
        self.retry_after.as_ref().and_then(|v| retry_after(v, crate::clock::now()))
    }
}
/// Seconds, or `Wed, 21 Oct 2026 07:28:00 GMT`.
fn retry_after(v: &str, now: i64) -> Option<Duration> {
    if let Ok(s) = v.trim().parse::<f64>() {
        return Duration::try_from_secs_f64(s).ok();
    }
    let parts: Vec<&str> = v.split_whitespace().collect();
    let [_, day, month, year, time, _] = parts[..] else { return None };
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = months.iter().position(|m| *m == month)? + 1;
    let at = parse_iso(&format!("{year}-{month:02}-{day}T{time}Z"))?;
    Some(Duration::from_millis((at - now).max(0) as u64))
}

/// `https://host:port` of an address, in lower case and without the usual port.
pub(crate) fn origin(url: &str) -> Option<String> {
    if url.starts_with("iroh:") {
        // Case matters in none of its forms, but a ticket stays as it is.
        return url.split('/').next().map(String::from);
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let host = rest.split(['/', '\\', '?', '#']).next().filter(|h| !h.is_empty())?.to_ascii_lowercase();
    let usual = if scheme == "https" { ":443" } else { ":80" };
    Some(format!("{scheme}://{}", host.strip_suffix(usual).unwrap_or(&host)))
}
/// Where a redirect leads. A server must not send its clients to another one: that could
/// be one that only the client can reach.
#[cfg_attr(target_family = "wasm", allow(dead_code))]
fn redirected(from: &str, to: &str) -> Result<String> {
    let base = origin(from).unwrap_or_default();
    let next = match to {
        _ if to.starts_with("//") => format!("{}:{to}", base.split(':').next().unwrap_or_default()),
        _ if to.starts_with('/') => format!("{base}{to}"),
        _ if to.contains("://") => to.into(),
        _ => anyhow::bail!("Server returned an invalid redirect target: {to}"),
    };
    let there = origin(&next).unwrap_or_default();
    anyhow::ensure!(there == base, "Refusing to follow cross-origin redirect to {there}");
    Ok(next)
}

#[cfg(not(target_family = "wasm"))]
#[derive(Clone)]
pub struct Transport(ureq::Agent);

#[cfg(not(target_family = "wasm"))]
impl Default for Transport {
    fn default() -> Self {
        Self::with_patience(Duration::from_secs(120))
    }
}

#[cfg(not(target_family = "wasm"))]
impl Transport {
    /// How long the other side may keep silent. A large transfer over a slow connection
    /// may take longer.
    fn with_patience(silence: Duration) -> Self {
        let c = ureq::Agent::config_builder().http_status_as_error(false).max_redirects(0);
        let c = c.timeout_connect(Some(Duration::from_secs(30))).timeout_per_read(Some(silence)).timeout_per_write(Some(silence));
        Self(c.build().into())
    }
    pub fn post(&self, url: &str, content_type: &str, auth: Option<&str>, body: &[u8]) -> Result<Answer> {
        if Locator::is_one(url) {
            return rpc::ask("POST", url, auth, body);
        }
        self.request(url, |url| {
            let req = self.0.post(url).header("content-type", content_type);
            auth.iter().fold(req, |r, a| r.header("authorization", *a)).send(body)
        })
    }
    pub fn get(&self, url: &str, auth: Option<&str>) -> Result<Answer> {
        if Locator::is_one(url) {
            return rpc::ask("GET", url, auth, &[]);
        }
        self.request(url, |url| auth.iter().fold(self.0.get(url), |r, a| r.header("authorization", *a)).call())
    }
    /// Any method, with JSON.
    pub fn call(&self, method: &str, url: &str, auth: Option<&str>, body: Option<&[u8]>) -> Result<Answer> {
        if Locator::is_one(url) {
            return rpc::ask(method, url, auth, body.unwrap_or_default());
        }
        self.request(url, |url| {
            let req = ureq::http::Request::builder().method(method).uri(url).header("content-type", "application/json");
            let req = auth.iter().fold(req, |r, a| r.header("authorization", *a));
            match body {
                Some(b) => self.0.run(req.body(b)?),
                None => self.0.run(req.body(())?),
            }
        })
    }
    fn request(&self, url: &str, ask: impl Fn(&str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Answer> {
        const MAX_BODY: u64 = 256 << 20;
        let mut url = url.to_string();
        for _ in 0..=3 {
            let mut res = ask(&url)?;
            let header = |name: &str| res.headers().get(name).and_then(|v| v.to_str().ok()).map(String::from);
            if (300..400).contains(&res.status().as_u16()) {
                let to = header("location").ok_or_else(|| anyhow::anyhow!("Server returned a redirect that cannot be safely followed"))?;
                url = redirected(&url, &to)?;
                continue;
            }
            let (status, retry_after) = (res.status().as_u16(), header("retry-after"));
            let body = res.body_mut().with_config().limit(MAX_BODY).read_to_vec()?;
            return Ok(Answer { status, body, retry_after });
        }
        anyhow::bail!("Too many redirects (>3)")
    }
    /// An answer that arrives bit by bit. Ends if the server is silent for too long.
    pub fn stream(url: &str, query: &[(&str, String)], auth: &str) -> Result<Stream> {
        if Locator::is_one(url) {
            return rpc::open_feed(url, query, auth);
        }
        let agent = Self::with_patience(Duration::from_secs(90)).0;
        let req = agent.get(url).header("accept", "text/event-stream").header("authorization", auth);
        let res = query.iter().fold(req, |r, (k, v)| r.query(k, v)).call()?;
        let kind = res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
        Ok(Stream {
            status: res.status().as_u16(),
            is_events: kind.starts_with("text/event-stream"),
            body: Box::new(res.into_body().into_reader()),
        })
    }
}
#[cfg(not(target_family = "wasm"))]
pub struct Stream {
    pub status: u16,
    pub is_events: bool,
    pub body: Box<dyn std::io::Read + Send>,
}

#[cfg(target_family = "wasm")]
#[derive(Clone, Default)]
pub struct Transport(());

#[cfg(target_family = "wasm")]
impl Transport {
    pub fn get(&self, url: &str, auth: Option<&str>) -> Result<Answer> {
        if Locator::is_one(url) {
            return rpc::ask("GET", url, auth, &[]);
        }
        self.request("GET", url, &auth.map(|a| ("authorization", a)).into_iter().collect::<Vec<_>>(), None)
    }
    pub fn post(&self, url: &str, content_type: &str, auth: Option<&str>, body: &[u8]) -> Result<Answer> {
        if Locator::is_one(url) {
            return rpc::ask("POST", url, auth, body);
        }
        let auth = auth.map(|a| ("authorization", a));
        let headers: Vec<(&str, &str)> = [("content-type", content_type)].into_iter().chain(auth).collect();
        self.request("POST", url, &headers, Some(body))
    }
    pub fn call(&self, method: &str, url: &str, auth: Option<&str>, body: Option<&[u8]>) -> Result<Answer> {
        if Locator::is_one(url) {
            return rpc::ask(method, url, auth, body.unwrap_or_default());
        }
        let auth = auth.map(|a| ("authorization", a));
        let headers: Vec<(&str, &str)> = [("content-type", "application/json")].into_iter().chain(auth).collect();
        self.request(method, url, &headers, body)
    }
    fn request(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Result<Answer> {
        if let Some(answer) = body.and_then(|b| ahead::take(url, b)) {
            return Ok(answer);
        }
        use web_sys::{XmlHttpRequest, XmlHttpRequestResponseType::Arraybuffer};
        let run = || {
            let x = XmlHttpRequest::new()?;
            x.open_with_async(method, url, false)?;
            x.set_response_type(Arraybuffer);
            headers.iter().try_for_each(|(k, v)| x.set_request_header(k, v))?;
            x.send_with_opt_u8_array(body)?;
            let retry_after = x.get_response_header("retry-after")?;
            Ok(Answer { status: x.status()?, body: js_sys::Uint8Array::new(&x.response()?).to_vec(), retry_after })
        };
        run().map_err(|e: wasm_bindgen::JsValue| rpc::broken(format!("request failed: {e:?}")))
    }
}

/// Requests whose answers are needed soon. While this worker computes, the browser fetches them; the answers get in as
/// soon as the worker waits for something, which it does between the parts of a sync.
#[cfg(target_family = "wasm")]
mod ahead {
    use super::Answer;
    use js_sys::{Promise, Uint8Array};
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::{future_to_promise, JsFuture};
    use web_sys::{Headers, Request, RequestInit, Response, WorkerGlobalScope};

    /// Each may be as large as a batch. More are not asked for.
    const MOST: usize = 4;
    /// How often to wait without an answer being used. After that something is wrong, and requests go the usual way.
    const PATIENCE: u32 = 3;

    enum Asked {
        Waits(Promise),
        Here(Answer),
    }
    type Key = (String, Vec<u8>);
    thread_local! {
        static ALL: RefCell<HashMap<Key, Asked>> = RefCell::default();
        static WAITED: Cell<u32> = const { Cell::new(0) };
        static IN_PARTS: Cell<bool> = const { Cell::new(false) };
        /// The one that was asked for last, also if that was not for the first time.
        static NEXT: RefCell<Option<Key>> = const { RefCell::new(None) };
    }

    async fn fetch(request: Request) -> Result<Answer, JsValue> {
        let scope: WorkerGlobalScope = js_sys::global().dyn_into()?;
        let r: Response = JsFuture::from(scope.fetch_with_request(&request)).await?.dyn_into()?;
        let retry_after = r.headers().get("retry-after")?;
        let body = Uint8Array::new(&JsFuture::from(r.array_buffer()?).await?).to_vec();
        Ok(Answer { status: r.status(), body, retry_after })
    }
    /// As long as it is there, a sync runs in parts. Any other could not wait: it has to go on to its end at once.
    pub struct InParts;
    impl InParts {
        pub fn new() -> Self {
            IN_PARTS.set(true);
            Self
        }
    }
    impl Drop for InParts {
        fn drop(&mut self) {
            IN_PARTS.set(false);
        }
    }
    pub fn ahead(url: String, auth: &str, body: String) {
        if !IN_PARTS.get() {
            return;
        }
        let key = (url, body.into_bytes());
        NEXT.set(Some(key.clone()));
        if ALL.with_borrow(|all| all.len() >= MOST || all.contains_key(&key)) {
            return;
        }
        let request = || {
            let (headers, init) = (Headers::new()?, RequestInit::new());
            headers.set("content-type", "application/json")?;
            headers.set("authorization", auth)?;
            init.set_method("POST");
            init.set_headers(&headers);
            init.set_body(&Uint8Array::from(&key.1[..]));
            Request::new_with_str_and_init(&key.0, &init)
        };
        let Ok(request) = request() else { return };
        let of = key.clone();
        let done = future_to_promise(async move {
            let answer = fetch(request).await;
            ALL.with_borrow_mut(|all| {
                // Nobody may want it any more. After an error it is asked for again.
                if all.remove(&of).is_some() {
                    _ = answer.map(|a| all.insert(of, Asked::Here(a)));
                }
            });
            Ok(JsValue::UNDEFINED)
        });
        ALL.with_borrow_mut(|all| all.insert(key, Asked::Waits(done)));
    }
    /// One that is still on its way is not waited for.
    pub fn take(url: &str, body: &[u8]) -> Option<Answer> {
        match ALL.with_borrow_mut(|all| all.remove(&(url.into(), body.into())))? {
            Asked::Here(a) => {
                WAITED.set(0);
                Some(a)
            }
            Asked::Waits(_) => None,
        }
    }
    fn next() -> Option<Promise> {
        let next = NEXT.with_borrow(Clone::clone)?;
        ALL.with_borrow(|all| if let Some(Asked::Waits(p)) = all.get(&next) { Some(p.clone()) } else { None })
    }
    /// Whether this part should end here.
    pub fn ends_part() -> bool {
        IN_PARTS.get() && is_waiting()
    }
    /// Whether it makes sense to wait for `answer` before going on.
    pub fn is_waiting() -> bool {
        WAITED.get() < PATIENCE && next().is_some()
    }
    /// Is there as soon as the answer is that was asked for last.
    pub fn answer() -> Promise {
        WAITED.set(WAITED.get() + 1);
        next().unwrap_or_else(|| Promise::resolve(&JsValue::UNDEFINED))
    }
    pub fn forget() {
        ALL.with_borrow_mut(HashMap::clear);
        NEXT.set(None);
        WAITED.set(0);
    }
}
#[cfg(target_family = "wasm")]
pub use ahead::{ahead, answer, ends_part, forget as forget_answers, is_waiting, InParts};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_to_come_back() {
        let now = parse_iso("2026-10-21T07:27:30Z").unwrap();
        for (v, secs) in
            [("7", Some(7)), (" 0 ", Some(0)), ("Wed, 21 Oct 2026 07:28:00 GMT", Some(30)), ("Wed, 21 Oct 2020 07:28:00 GMT", Some(0))]
        {
            assert_eq!(retry_after(v, now).map(|d| d.as_secs()), secs, "{v}");
        }
        for v in ["", "-1", "NaN", "inf", "soon", "Wed, 21 Foo 2026 07:28:00 GMT"] {
            assert_eq!(retry_after(v, now), None, "{v}");
        }
    }

    #[test]
    fn redirects_stay_at_the_server() {
        let at = "https://Sync.example.com:443/tenant/sync";
        assert_eq!(redirected(at, "/v2/x").unwrap(), "https://sync.example.com/v2/x");
        assert_eq!(redirected(at, "https://sync.example.com/y").unwrap(), "https://sync.example.com/y");
        for bad in [
            "http://sync.example.com/",
            "https://sync.example.com:8443/",
            "//10.0.0.1/",
            "https://sync.example.com@evil.org/",
            "x",
            "file:///etc",
        ] {
            assert!(redirected(at, bad).is_err(), "{bad}");
        }
    }
}
