//! Local HTTP fixtures for Chromium integration tests.

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub(super) struct LocalBrowserFixture {
    pub(super) origin: String,
    pub(super) requests: Arc<Mutex<Vec<String>>>,
    stopped: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl LocalBrowserFixture {
    pub(super) fn start() -> Self {
        // Bind only loopback. 127.0.0.2 is a local canary: if Chromium
        // ever sends the excluded request, it reaches this fixture and
        // is recorded instead of leaving the machine.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local browser fixture");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("fixture address").port();
        let canary_listener =
            TcpListener::bind(("127.0.0.2", port)).expect("bind out-of-scope loopback canary");
        canary_listener
            .set_nonblocking(true)
            .expect("nonblocking canary listener");
        let origin = format!("http://127.0.0.1:{port}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let stopped = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stopped);
        let worker = thread::spawn(move || {
            while !stop_worker.load(Ordering::Relaxed) {
                let mut accepted = None;
                for candidate in [&listener, &canary_listener] {
                    match candidate.accept() {
                        Ok(connection) => {
                            // Accepted sockets inherit the listener's non-blocking mode on Windows and BSD.
                            connection
                                .0
                                .set_nonblocking(false)
                                .expect("blocking socket");
                            accepted = Some(connection);
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(error) => panic!("fixture accept failed: {error}"),
                    }
                }
                let Some((mut socket, _)) = accepted else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let _ = socket.set_read_timeout(Some(Duration::from_secs(1)));
                let mut bytes = Vec::new();
                let mut chunk = [0; 2048];
                while bytes.len() < 8192 && !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => bytes.extend_from_slice(&chunk[..count]),
                    }
                }
                let request = String::from_utf8_lossy(&bytes).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let method = if request
                    .lines()
                    .any(|line| line.eq_ignore_ascii_case("Upgrade: websocket"))
                {
                    "UPGRADE"
                } else {
                    request.split_whitespace().next().unwrap_or("UNKNOWN")
                };
                recorded
                    .lock()
                    .expect("request log")
                    .push(format!("{method} {path}"));
                if path == "/provenance-entry" {
                    let _ = socket.write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /provenance-page\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let (content_type, body) = match path {
                    "/" => (
                        "text/html",
                        format!(
                            "<script src='/app.js'></script><img src='http://127.0.0.2:{port}/out-of-scope'><button id='delete' onclick=\"fetch('/click-delete', {{method:'DELETE'}}).catch(() => {{}})\">Delete account</button>"
                        ),
                    ),
                    "/destructive-ui" => (
                        "text/html",
                        "<button id='safe' onclick=\"fetch('/ui-safe')\">Load more</button>\
                         <button onclick=\"fetch('/ui-delete',{method:'DELETE'})\">Remove it</button>\
                         <button aria-label='Sign out' onclick=\"fetch('/ui-signout',{method:'POST'})\">x</button>\
                         <div role='button' onclick=\"fetch('/ui-pay',{method:'POST'})\">Pay now</div>\
                         <form method='post' action='/ui-form-post'><button type='submit'>Save</button></form>"
                            .to_owned(),
                    ),
                    "/input-controls" => (
                        "text/html",
                        "<input type='button' value='Load' onclick=\"fetch('/input-click')\">\
                         <form method='post' action='/input-post-submit'><input type='submit' value='Delete'></form>\
                         <input type='reset' value='Clear'>"
                            .to_owned(),
                    ),
                    "/aria-widgets" => (
                        "text/html",
                        "<div role='checkbox' aria-checked='false' onclick=\"fetch('/aria-checkbox-toggle')\">Enable feature</div>\
                         <div role='menuitem' aria-label='Delete item' onclick=\"fetch('/aria-menuitem-delete',{method:'DELETE'})\">x</div>"
                            .to_owned(),
                    ),
                    "/select-destructive-option" => (
                        "text/html",
                        "<select onchange=\"fetch('/select-' + this.value)\">\
                         <option value='placeholder' selected disabled>Choose…</option>\
                         <option value='all'>All</option>\
                         <option value='delete'>Delete all users</option>\
                         </select>"
                            .to_owned(),
                    ),
                    "/select-safe" => (
                        "text/html",
                        "<select onchange=\"fetch('/select-changed')\">\
                         <option value='a' selected>Option A</option>\
                         <option value='b'>Option B</option>\
                         </select>"
                            .to_owned(),
                    ),
                    "/many-buttons" => (
                        "text/html",
                        (0..12).fold(String::new(), |mut html, i| {
                            use std::fmt::Write;
                            let _ = write!(
                                html,
                                "<button id='b{i}' onclick=\"fetch('/btn-{i}')\">Button {i}</button>"
                            );
                            html
                        }),
                    ),
                    "/websocket-probe" => (
                        "text/html",
                        format!("<script>new WebSocket('ws://127.0.0.1:{port}/ws-in-scope').onerror=()=>{{}}; new WebSocket('ws://127.0.0.2:{port}/ws-out-of-scope').onerror=()=>{{}}; fetch('/probe-executed');fetch('/probe-control');</script>"),
                    ),
                    "/provenance-page" => (
                        "text/html",
                        "<script src='/provenance.js'></script><iframe src='/provenance-child'></iframe>".to_owned(),
                    ),
                    "/provenance-child" => (
                        "text/html",
                        "<script src='/provenance.js'></script>".to_owned(),
                    ),
                    "/provenance.js" => (
                        "application/javascript",
                        "debugger; fetch('/provenance-shared').catch(() => {}); new WebSocket('ws://' + location.host + '/socket' + location.pathname).onerror = () => {};".to_owned(),
                    ),
                    "/app.js" => (
                        "application/javascript",
                        "fetch('/api/captured').catch(() => {}); fetch('/onload-post', {method:'POST'}).catch(() => {}); fetch('/same'); fetch('/same', {method:'POST'}).catch(() => {});".to_owned(),
                    ),
                    path if path.starts_with("/domxss-vuln") => (
                        "text/html",
                        "<div id='out'></div><input id='q' type='text'>                         <script>                         const render = v => { document.getElementById('out').innerHTML = v; };                         const fromHash = () => render(decodeURIComponent(location.hash.slice(1)));                         window.addEventListener('hashchange', fromHash);                         window.addEventListener('message', e => render(String(e.data)));                         document.getElementById('q').addEventListener('input', e => render(e.target.value));                         const q = new URLSearchParams(location.search).get('webrev_canary');                         if (q) render(q);                         </script>"
                            .to_owned(),
                    ),
                    path if path.starts_with("/domxss-safe") => (
                        "text/html",
                        "<div id='out'></div><input id='q' type='text'>                         <script>                         const render = v => { document.getElementById('out').textContent = v; };                         window.addEventListener('hashchange', () => render(location.hash));                         window.addEventListener('message', e => render(String(e.data)));                         document.getElementById('q').addEventListener('input', e => render(e.target.value));                         </script>"
                            .to_owned(),
                    ),
                    _ => ("text/plain", "ok".to_owned()),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes());
            }
        });
        Self {
            origin,
            requests,
            stopped,
            worker: Some(worker),
        }
    }
}

impl Drop for LocalBrowserFixture {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.worker
            .take()
            .expect("fixture worker")
            .join()
            .expect("fixture thread");
    }
}
