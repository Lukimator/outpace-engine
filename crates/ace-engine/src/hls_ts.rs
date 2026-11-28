//! Serve an HTTP(S) HLS origin as one continuous MPEG-TS stream (`OUTPACE_HLS_AS_TS=1`).
//!
//! Some Acestream catalog entries are not swarms but an origin `.m3u8` (seen 28-11-2026 on
//! several general-entertainment and local TV channels). The official engine plays them through
//! `/ace/getstream` like any other channel; Outpace answered with the manifest URL, which an
//! Ace client expecting MPEG-TS (a gateway, aceproxy, a TV player) cannot use. This follows the
//! live media playlist and writes each new TS segment, in order, into a single body.
//! Only unencrypted TS segments make sense here; fMP4/encrypted playlists end the stream.

use ace_media::hls_input::{Playlist, ResourceKind};
use ace_swarm::http_fetch::{self, FetchLimits, FetchPolicy, FetchUrl};
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{mpsc, watch};

const LIMITS: FetchLimits = FetchLimits {
    connect_timeout: Duration::from_secs(10),
    headers_timeout: Duration::from_secs(30),
    source_response: false,
};
/// Segments to start from on the first playlist (like a player joining live).
const START_BACK: usize = 3;
/// Give up after this long without a single new segment.
const STALL: Duration = Duration::from_secs(45);
const MAX_PLAYLIST: usize = 1024 * 1024;
const MAX_TOKENS: usize = 64;
/// Some broadcaster origins refuse library user agents (403) and redirect to their CDN.
const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";
const MAX_REDIRECTS: u8 = 3;

pub fn enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("OUTPACE_HLS_AS_TS").is_ok_and(|v| v == "1"))
}

static TOKENS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

/// Remember `manifest_url` behind an opaque token for `/ace/hlsts/{token}`.
pub fn register(manifest_url: &str) -> String {
    let token = hex::encode(rand::random::<[u8; 16]>());
    let mut guard = TOKENS.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() >= MAX_TOKENS {
        map.clear();
    }
    map.insert(token.clone(), manifest_url.to_owned());
    token
}

pub fn lookup(token: &str) -> Option<String> {
    TOKENS.lock().unwrap().as_ref()?.get(token).cloned()
}

async fn open(
    url: &FetchUrl,
    cancel: &watch::Receiver<bool>,
) -> Option<(http_fetch::GuardedBody, FetchUrl)> {
    http_fetch::open_following(
        url,
        FetchPolicy::default(),
        LIMITS,
        cancel.clone(),
        USER_AGENT,
        MAX_REDIRECTS,
    )
    .await
    .ok()
}

/// The whole body and the URL it finally came from (after redirects).
async fn fetch(
    url: &FetchUrl,
    cancel: &watch::Receiver<bool>,
    cap: usize,
) -> Option<(Vec<u8>, FetchUrl)> {
    let (mut body, final_url) = open(url, cancel).await?;
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = body.next_chunk().await {
        out.extend_from_slice(&chunk);
        if out.len() > cap {
            return None;
        }
    }
    Some((out, final_url))
}

/// The MPEG-TS byte stream of a live HLS origin. Ends when the client goes away, the origin
/// stops producing segments for [`STALL`], or the playlist is not usable.
pub fn stream(manifest_url: String) -> mpsc::Receiver<Result<Bytes, std::io::Error>> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let (_keep, cancel) = watch::channel(false);
        let Ok(mut playlist_url) = FetchUrl::parse_source(&manifest_url, FetchPolicy::default())
        else {
            crate::alog!("[hls-ts] origin URL refused");
            return;
        };
        let mut last: Option<u64> = None;
        let mut last_progress = tokio::time::Instant::now();
        let mut variant_hops = 0;
        loop {
            if tx.is_closed() || last_progress.elapsed() > STALL {
                crate::alog!("[hls-ts] stream ended (client gone or origin stalled)");
                return;
            }
            let Some((body, base_url)) = fetch(&playlist_url, &cancel, MAX_PLAYLIST).await else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let Ok(playlist) = Playlist::parse(&body, Duration::from_secs(60)) else {
                crate::alog!("[hls-ts] unsupported playlist");
                return;
            };
            if playlist.segments().is_empty() {
                // A master playlist: follow its last variant (usually the highest rendition).
                let variant = playlist
                    .references()
                    .iter()
                    .rev()
                    .find(|r| r.kind == ResourceKind::Playlist);
                match variant
                    .and_then(|r| base_url.join_reference(&r.uri, FetchPolicy::default()).ok())
                {
                    Some(next) if variant_hops < 3 => {
                        variant_hops += 1;
                        playlist_url = next;
                        continue;
                    }
                    _ => {
                        crate::alog!("[hls-ts] no media playlist");
                        return;
                    }
                }
            }
            let segments = playlist.segments();
            let start = match last {
                Some(seq) => segments
                    .iter()
                    .position(|s| s.sequence > seq)
                    .unwrap_or(segments.len()),
                None => segments.len().saturating_sub(START_BACK),
            };
            let mut wait = Duration::from_secs(1);
            for seg in &segments[start..] {
                let Some(reference) = playlist.references().get(seg.reference_index) else {
                    continue;
                };
                let Ok(url) = base_url.join_reference(&reference.uri, FetchPolicy::default())
                else {
                    continue;
                };
                let Some((mut body, _)) = open(&url, &cancel).await else {
                    break; // retry this segment on the next playlist round
                };
                let mut complete = true;
                loop {
                    match body.next_chunk().await {
                        Ok(Some(chunk)) => {
                            if tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            complete = false;
                            break;
                        }
                    }
                }
                if !complete {
                    break;
                }
                last = Some(seg.sequence);
                last_progress = tokio::time::Instant::now();
                wait = (seg.duration / 2).clamp(Duration::from_millis(500), Duration::from_secs(4));
            }
            tokio::time::sleep(wait).await;
        }
    });
    rx
}
