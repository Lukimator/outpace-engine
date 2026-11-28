//! Live startup trace: what discovery and peer connection are doing for a stream, readable
//! while the start is still connecting. The status route otherwise shows only `connecting` /
//! `buffering` with zero bitrate, and the explanation (peers found, connects timing out,
//! rounds without a usable upstream) lives only in the operational log.
//!
//! Keyed by infohash because that is all the swarm layer knows; the engine binds its stream
//! id to the infohash once resolved. Updates happen a few times per connect attempt or DHT
//! walk, never on the media path. Bounded to [`CAPACITY`] streams, evicting the stalest.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const CAPACITY: usize = 64;

/// How a single upstream connect attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectOutcome {
    Connected,
    /// TCP connect failed or timed out: typically a peer reachable only over UDP or behind NAT.
    Tcp,
    Handshake,
    Window,
    Timeout,
    Denied,
}

#[derive(Clone, Debug)]
pub struct StartupTrace {
    started: Instant,
    last_event_at: Instant,
    pub last_event: &'static str,
    pub dht_walks: u32,
    pub dht_peers: u32,
    pub dht_nodes_queried: u32,
    pub attempts: u32,
    pub connected: u32,
    pub tcp_failed: u32,
    pub handshake_failed: u32,
    pub window_failed: u32,
    pub timed_out: u32,
    pub denied: u32,
    pub rounds_without_upstream: u32,
}

impl StartupTrace {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            last_event_at: now,
            last_event: "resolved",
            dht_walks: 0,
            dht_peers: 0,
            dht_nodes_queried: 0,
            attempts: 0,
            connected: 0,
            tcp_failed: 0,
            handshake_failed: 0,
            window_failed: 0,
            timed_out: 0,
            denied: 0,
            rounds_without_upstream: 0,
        }
    }

    fn touch(&mut self, event: &'static str) {
        self.last_event = event;
        self.last_event_at = Instant::now();
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "elapsed_ms": self.started.elapsed().as_millis() as u64,
            "last_event": self.last_event,
            "last_event_ago_ms": self.last_event_at.elapsed().as_millis() as u64,
            "dht": {
                "walks": self.dht_walks,
                "peers": self.dht_peers,
                "nodes_queried": self.dht_nodes_queried,
            },
            "connects": {
                "attempts": self.attempts,
                "connected": self.connected,
                "tcp_failed": self.tcp_failed,
                "handshake_failed": self.handshake_failed,
                "window_failed": self.window_failed,
                "timed_out": self.timed_out,
                "denied": self.denied,
            },
            "rounds_without_upstream": self.rounds_without_upstream,
        })
    }
}

#[derive(Default)]
struct Registry {
    traces: HashMap<[u8; 20], StartupTrace>,
    ids: HashMap<String, [u8; 20]>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

/// A new start for `id` resolved to `infohash`: restart its trace from zero.
pub fn begin(id: &str, infohash: [u8; 20]) {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    if !reg.traces.contains_key(&infohash) && reg.traces.len() >= CAPACITY {
        if let Some(stalest) = reg
            .traces
            .iter()
            .min_by_key(|(_, t)| t.last_event_at)
            .map(|(k, _)| *k)
        {
            reg.traces.remove(&stalest);
            reg.ids.retain(|_, ih| *ih != stalest);
        }
    }
    reg.traces
        .insert(infohash, StartupTrace::new(Instant::now()));
    reg.ids.insert(id.to_owned(), infohash);
}

fn update(infohash: &[u8; 20], f: impl FnOnce(&mut StartupTrace)) {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(trace) = reg.traces.get_mut(infohash) {
        f(trace);
    }
}

pub fn record_connect(infohash: &[u8; 20], outcome: ConnectOutcome) {
    update(infohash, |t| {
        t.attempts += 1;
        match outcome {
            ConnectOutcome::Connected => t.connected += 1,
            ConnectOutcome::Tcp => t.tcp_failed += 1,
            ConnectOutcome::Handshake => t.handshake_failed += 1,
            ConnectOutcome::Window => t.window_failed += 1,
            ConnectOutcome::Timeout => t.timed_out += 1,
            ConnectOutcome::Denied => t.denied += 1,
        }
        t.touch(match outcome {
            ConnectOutcome::Connected => "peer-connected",
            _ => "connect-failed",
        });
    });
}

pub fn record_dht_walk(infohash: &[u8; 20], peers: usize, nodes_queried: usize) {
    update(infohash, |t| {
        t.dht_walks += 1;
        t.dht_peers += peers as u32;
        t.dht_nodes_queried += nodes_queried as u32;
        t.touch("dht-walk-done");
    });
}

pub fn record_no_usable_upstream(infohash: &[u8; 20]) {
    update(infohash, |t| {
        t.rounds_without_upstream += 1;
        t.touch("no-usable-upstream");
    });
}

/// Trace for the engine stream id bound by [`begin`], if any.
pub fn snapshot(id: &str) -> Option<StartupTrace> {
    let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.ids.get(id).and_then(|ih| reg.traces.get(ih)).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_restarts_per_id() {
        let ih = [7u8; 20];
        begin("trace-test", ih);
        record_connect(&ih, ConnectOutcome::Tcp);
        record_connect(&ih, ConnectOutcome::Connected);
        record_dht_walk(&ih, 5, 40);
        record_no_usable_upstream(&ih);
        let t = snapshot("trace-test").unwrap();
        assert_eq!((t.attempts, t.connected, t.tcp_failed), (2, 1, 1));
        assert_eq!((t.dht_walks, t.dht_peers), (1, 5));
        assert_eq!(t.last_event, "no-usable-upstream");
        begin("trace-test", ih);
        assert_eq!(snapshot("trace-test").unwrap().attempts, 0);
    }
}
