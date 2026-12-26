//! Small shared helpers.

use std::sync::{Once, OnceLock};
use std::time::Instant;

/// When this process started, for the uptime the Panel displays.
static STARTED: OnceLock<Instant> = OnceLock::new();

/// Records the start of the process. Called once, early in `main`.
///
/// Set explicitly rather than lazily on the first read, so the uptime is the
/// agent's and not the time since something first asked for it.
pub fn mark_start() {
    let _ = STARTED.set(Instant::now());
}

/// How long the agent has been running. Zero until [`mark_start`] is called.
pub fn uptime() -> std::time::Duration {
    STARTED.get().map(Instant::elapsed).unwrap_or_default()
}

/// Tunes the system allocator for a long running, mostly idle agent.
///
/// glibc creates up to 8 malloc arenas per core for multi-threaded programs,
/// which leaves a lot of retained memory around after bursts of work (polling
/// a whole cluster, streaming a console). Two arenas are plenty here.
pub fn tune_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc")))]
    // SAFETY: mallopt only adjusts allocator parameters; called before any
    // other thread is spawned.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

/// Returns freed heap memory to the operating system (glibc only).
///
/// The boot sequence calls it every 2 minutes on the blocking pool, since
/// trimming a large heap is not instantaneous.
pub fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc")))]
    // SAFETY: malloc_trim is thread safe and has no preconditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Installs the process wide rustls crypto provider (ring). Idempotent.
///
/// `ring` is used on purpose: it builds without cmake/nasm and keeps the binary
/// small. Its lack of post-quantum key exchange is acceptable for the traffic
/// here, which is Panel <-> agent and agent <-> local hypervisor API.
#[allow(deprecated)]
pub fn init_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Formats a byte count using binary units: `512 B`, `1.50 KiB`, up to PiB.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{bytes} B") } else { format!("{v:.2} {}", UNITS[i]) }
}

/// Formats a duration in seconds as `3d 4h 12m`, keeping the two largest units.
pub fn human_duration(seconds: u64) -> String {
    let (d, h, m, s) = (seconds / 86_400, (seconds % 86_400) / 3_600, (seconds % 3_600) / 60, seconds % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

/// Sends a notification to systemd (`sd_notify`) when running as a
/// `Type=notify` service. Silently does nothing otherwise.
#[cfg(unix)]
pub fn sd_notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let path = path.to_string_lossy().to_string();
    let sock = match std::os::unix::net::UnixDatagram::unbound() {
        Ok(s) => s,
        Err(_) => return,
    };
    // `NOTIFY_SOCKET` is a filesystem path or, with a leading `@`, the name of
    // an abstract socket.
    if let Some(abstract_name) = path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
            let _ = sock.send_to_addr(state.as_bytes(), &addr);
        }
    } else {
        let _ = sock.send_to(state.as_bytes(), &path);
    }
}

/// Stand-in so the crate still builds where the tests are run. The agent is
/// only released for Linux.
#[cfg(not(unix))]
pub fn sd_notify(_state: &str) {}

/// Drop guard running a closure when it goes out of scope.
///
/// Used to release busy flags and clean temporary state on every exit path,
/// early returns and panics included. Bind it to a named variable (`_guard`):
/// `let _ = Defer::new(..)` runs the closure immediately.
pub struct Defer<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Defer<F> {
    pub fn new(f: F) -> Self {
        Self(Some(f))
    }
}

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.50 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.00 GiB");
    }

    #[test]
    fn durations() {
        assert_eq!(human_duration(45), "45s");
        assert_eq!(human_duration(125), "2m 5s");
        assert_eq!(human_duration(7_300), "2h 1m");
        assert_eq!(human_duration(180_000), "2d 2h");
    }
}
