//! Hand inbound peer connections to a live pool following the same infohash.
//!
//! The official engine pulls most live media from peers that dial *it* (peers behind NAT
//! cannot be dialled from outside). A pool that only ever dials out misses them, so a live
//! pool registers here and the seed listener offers it each inbound connection for that
//! infohash. Off unless `OUTPACE_ADOPT_INBOUND=1`.
use ace_peer::session::PeerSession;
use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// An accepted, handshaken inbound connection the listener is offering to a live pool.
pub struct Offer {
    pub session: PeerSession<TcpStream>,
    pub addr: SocketAddrV4,
}

type Sinks = HashMap<[u8; 20], Vec<(u64, mpsc::Sender<Offer>)>>;

fn sinks() -> &'static Mutex<Sinks> {
    static SINKS: OnceLock<Mutex<Sinks>> = OnceLock::new();
    SINKS.get_or_init(Mutex::default)
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("OUTPACE_ADOPT_INBOUND").is_ok_and(|v| v == "1" || v == "true")
    })
}

/// How far behind our newest piece an inbound peer may be and still be adopted.
/// 0 (default) keeps the original rule: only peers strictly ahead of us. Peers at
/// our level are the ones exchanging each new piece as it appears, and the official
/// engine takes ~98% of its live download from exactly those inbound connections
/// (measured 22-11-2026, Racing-Real Sociedad). `OUTPACE_ADOPT_LAG_PIECES`.
pub fn adopt_lag_pieces() -> i64 {
    static LAG: OnceLock<i64> = OnceLock::new();
    *LAG.get_or_init(|| {
        std::env::var("OUTPACE_ADOPT_LAG_PIECES")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|v: &i64| *v >= 0)
            .unwrap_or(0)
    })
}

/// Removes its sink when the owning pool ends, so the listener never offers to a dead pool.
pub struct Registration {
    infohash: [u8; 20],
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut sinks = sinks().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = sinks.get_mut(&self.infohash) {
            list.retain(|(id, _)| *id != self.id);
            if list.is_empty() {
                sinks.remove(&self.infohash);
                floors()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.infohash);
            }
        }
    }
}

fn floors() -> &'static Mutex<HashMap<[u8; 20], i64>> {
    static FLOORS: OnceLock<Mutex<HashMap<[u8; 20], i64>>> = OnceLock::new();
    FLOORS.get_or_init(Mutex::default)
}

/// The live pool for `infohash` publishes the lowest live `max_piece` it still accepts.
/// Seen 27-11-2026: every inbound peer the pool dropped as stale was 33-100 pieces behind
/// its cursor, and the dropped connection was lost to the seeder too. Such a peer dialled in
/// to download; the listener now keeps serving it instead of offering it (see [`floor`]).
pub fn note_floor(infohash: [u8; 20], min_max_piece: i64) {
    floors()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(infohash, min_max_piece);
}

/// The floor last published for `infohash`, if a pool follows it.
pub fn floor(infohash: &[u8; 20]) -> Option<i64> {
    floors()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(infohash)
        .copied()
}

pub fn register(infohash: [u8; 20], tx: mpsc::Sender<Offer>) -> Registration {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    sinks()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(infohash)
        .or_default()
        .push((id, tx));
    Registration { infohash, id }
}

/// True when some live pool for `infohash` has room for another offer right now. Checked
/// before taking the connection away from the seeder, so a refused offer costs nothing.
pub fn wants(infohash: &[u8; 20]) -> bool {
    let sinks = sinks().lock().unwrap_or_else(|e| e.into_inner());
    sinks
        .get(infohash)
        .is_some_and(|list| list.iter().any(|(_, tx)| tx.capacity() > 0))
}

/// Offer a connection; hands it back when no pool for `infohash` takes it.
pub fn offer(infohash: &[u8; 20], mut offer: Offer) -> Result<(), Offer> {
    let sinks = sinks().lock().unwrap_or_else(|e| e.into_inner());
    let Some(list) = sinks.get(infohash) else {
        return Err(offer);
    };
    for (_, tx) in list {
        match tx.try_send(offer) {
            Ok(()) => return Ok(()),
            Err(mpsc::error::TrySendError::Full(o) | mpsc::error::TrySendError::Closed(o)) => {
                offer = o
            }
        }
    }
    Err(offer)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn tcp_offer() -> (Offer, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (
            Offer {
                session: PeerSession::new(server),
                addr,
            },
            client,
        )
    }

    #[tokio::test]
    async fn offers_reach_a_registered_pool_and_stop_after_it_ends() {
        let ih = [0x51u8; 20];
        let (tx, mut rx) = mpsc::channel(1);
        assert!(!wants(&ih));
        let reg = register(ih, tx);
        assert!(wants(&ih));
        let (o, _c1) = tcp_offer().await;
        assert!(offer(&ih, o).is_ok());
        assert!(!wants(&ih), "a full sink must not be offered more");
        let (o, _c2) = tcp_offer().await;
        assert!(offer(&ih, o).is_err());
        assert!(rx.recv().await.is_some());
        drop(reg);
        assert!(!wants(&ih));
        let (o, _c3) = tcp_offer().await;
        assert!(offer(&ih, o).is_err());
    }

    #[test]
    fn the_floor_follows_the_pool_and_goes_away_with_it() {
        let ih = [0x52u8; 20];
        assert_eq!(
            floor(&ih),
            None,
            "no pool, no floor: the listener offers as before"
        );
        let (tx, _rx) = mpsc::channel(1);
        let first = register(ih, tx.clone());
        note_floor(ih, 100);
        assert_eq!(floor(&ih), Some(100));
        note_floor(ih, 140);
        assert_eq!(floor(&ih), Some(140), "the newest floor wins");
        let second = register(ih, tx);
        drop(first);
        assert_eq!(
            floor(&ih),
            Some(140),
            "kept while another pool follows the infohash"
        );
        drop(second);
        assert_eq!(
            floor(&ih),
            None,
            "a stale floor must not outlive the last pool"
        );
        assert_eq!(floor(&[0x53u8; 20]), None);
    }
}
