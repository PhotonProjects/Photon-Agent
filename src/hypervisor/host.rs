//! What the host itself is doing, read from the host itself.
//!
//! Some hypervisors answer this and some do not. Proxmox does, because its
//! API *is* the node's management plane. Incus reports what a machine is made
//! of — `GET /1.0/resources` gives its processors and its memory — but not how
//! busy it is; libvirt has no notion of a node status at all, since it manages
//! domains rather than the machine they run on; and Virtualizor answers for
//! its master's whole cluster, which is a summary rather than a reading.
//!
//! The agent is installed on the node, so the answer is a file read away.
//! Everything here is `/proc`, sampled between two calls where a rate is
//! needed, and every function degrades to zero rather than failing: a node
//! status missing its load average is still worth answering.
//!
//! Not every driver asks for every fact here: one whose hypervisor reports
//! the host itself needs none of it, and one that numbers its guests needs no
//! uptime arithmetic. The module is kept whole rather than cut down to the
//! driver a build happens to carry.
#![allow(dead_code)]

/// One reading of the host's processor counters.
#[derive(Debug, Clone, Copy)]
pub struct Sample {
    /// Jiffies spent doing anything at all.
    total: u64,
    /// Of those, jiffies spent doing nothing.
    idle: u64,
}

/// The host's name, which is what a daemon with no cluster of its own calls
/// its node.
pub fn name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().split('.').next().unwrap_or("").to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// Seconds since the host booted.
pub fn uptime() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0) as u64
}

/// Seconds since a moment, or zero if it never happened.
///
/// A hypervisor that records when a guest started rather than how long it has
/// been up leaves the subtraction to its driver, and they all want the same
/// one.
pub fn since(started: i64) -> u64 {
    if started <= 0 {
        return 0;
    }
    (chrono::Utc::now().timestamp() - started).max(0) as u64
}

/// How many processors the host has.
///
/// Used where a guest has no limit of its own: it sees all of them, so that
/// is what its usage is a fraction of.
pub fn processors() -> u32 {
    std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1)
}

/// The three load averages.
pub fn load() -> [f64; 3] {
    let Ok(text) = std::fs::read_to_string("/proc/loadavg") else { return [0.0; 3] };
    let mut values = text.split_whitespace().filter_map(|v| v.parse().ok());
    [values.next().unwrap_or(0.0), values.next().unwrap_or(0.0), values.next().unwrap_or(0.0)]
}

/// Swap in use and swap in total, in bytes.
pub fn swap() -> (u64, u64) {
    let total = meminfo("SwapTotal:");
    (total.saturating_sub(meminfo("SwapFree:")), total)
}

/// Memory in use and memory in total, in bytes.
///
/// "In use" is everything that is not available to a process that asks for it,
/// which counts the page cache as free — because it is. `MemFree` alone would
/// report a healthy host as nearly full.
pub fn memory() -> (u64, u64) {
    let total = meminfo("MemTotal:");
    let free = match meminfo("MemAvailable:") {
        0 => meminfo("MemFree:"),
        available => available,
    };
    (total.saturating_sub(free), total)
}

/// One counter of `/proc/meminfo`, in bytes.
fn meminfo(key: &str) -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else { return 0 };
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.split_whitespace().next()?.parse::<u64>().ok())
        .unwrap_or(0)
        // `/proc/meminfo` counts in kibibytes.
        * 1024
}

/// Bytes used and bytes in total on the root filesystem.
///
/// The node's own disk, not the pools its instances live on — those are
/// reported per storage.
#[cfg(unix)]
pub fn root_filesystem() -> (u64, u64) {
    let Ok(stat) = rustix::fs::statvfs("/") else { return (0, 0) };
    let block = stat.f_frsize;
    let total = stat.f_blocks.saturating_mul(block);
    // `f_bavail` is what an unprivileged process may still use, which is the
    // number a reader of a dashboard means by "free".
    let free = stat.f_bavail.saturating_mul(block);
    (total.saturating_sub(free), total)
}

#[cfg(not(unix))]
pub fn root_filesystem() -> (u64, u64) {
    (0, 0)
}

/// The fraction of the host's processors in use since the last reading, and
/// the reading to compare the next one against.
///
/// The first call of the agent's life has nothing to compare against and
/// answers zero rather than inventing a number out of a counter that has been
/// climbing since the host booted.
pub fn cpu_usage(previous: Option<Sample>) -> (f64, Option<Sample>) {
    let Some(current) = sample() else { return (0.0, previous) };
    let Some(previous) = previous else { return (0.0, Some(current)) };

    let elapsed = current.total.saturating_sub(previous.total);
    let idle = current.idle.saturating_sub(previous.idle);
    let fraction = if elapsed > 0 { 1.0 - (idle as f64 / elapsed as f64) } else { 0.0 };
    (fraction.clamp(0.0, 1.0), Some(current))
}

/// Reads the host's processor counters.
fn sample() -> Option<Sample> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    parse_cpu_line(line).map(|(total, idle)| Sample { total, idle })
}

/// Splits the `cpu` line of `/proc/stat` into everything and the idle part of
/// it.
///
/// The fields are, in order: user, nice, system, idle, iowait, irq, softirq,
/// steal, guest, guest_nice. Waiting on a disk counts as idle, because a
/// processor that is waiting is one an instance could be using.
fn parse_cpu_line(line: &str) -> Option<(u64, u64)> {
    let fields: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if fields.len() < 5 {
        return None;
    }
    let total: u64 = fields.iter().sum();
    Some((total, fields[3] + fields[4]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_processor_line_is_split_into_work_and_waiting() {
        // What a real /proc/stat looks like.
        let line = "cpu  115248 1234 45678 9876543 5432 0 2345 0 0 0";
        let (total, idle) = parse_cpu_line(line).expect("ten fields are enough");
        assert_eq!(idle, 9_876_543 + 5_432, "waiting on a disk is a processor an instance could use");
        assert_eq!(total, 115_248 + 1_234 + 45_678 + 9_876_543 + 5_432 + 2_345);
        assert!(parse_cpu_line("cpu 1 2").is_none(), "a line that short is not one of these");
    }

    #[test]
    fn the_first_reading_invents_nothing() {
        let (fraction, sample) = cpu_usage(None);
        assert_eq!(fraction, 0.0, "a counter climbing since boot says nothing about now");
        // On a host with no /proc there is nothing to keep either.
        assert_eq!(sample.is_some(), std::path::Path::new("/proc/stat").exists());
    }

    #[test]
    fn two_readings_make_a_fraction() {
        let before = Sample { total: 1000, idle: 800 };
        let after = Sample { total: 2000, idle: 1600 };
        // 1000 jiffies passed, 800 of them idle.
        let elapsed = after.total - before.total;
        let idle = after.idle - before.idle;
        assert_eq!(1.0 - (idle as f64 / elapsed as f64), 0.19999999999999996);
    }

    #[test]
    fn a_guest_that_never_started_has_no_uptime() {
        assert_eq!(since(0), 0, "the zero date is not a moment in the past");
        assert_eq!(since(-1), 0);
        let a_minute_ago = chrono::Utc::now().timestamp() - 60;
        assert!((59..=61).contains(&since(a_minute_ago)));
    }
}
