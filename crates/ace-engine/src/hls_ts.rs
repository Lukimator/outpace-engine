//! Serve an HTTP(S) HLS origin as one continuous MPEG-TS stream (`OUTPACE_HLS_AS_TS=1`).
//!
//! Some Acestream catalog entries are not swarms but an origin `.m3u8` (seen 28-11-2026 on
//! several general-entertainment and local TV channels). The official engine plays them through
//! `/ace/getstream` like any other channel; Outpace answered with the manifest URL, which an
//! Ace client expecting MPEG-TS (a gateway, aceproxy, a TV player) cannot use. This follows the
//! live media playlist and writes each new TS segment, in order, into a single body.
//! Only unencrypted TS segments make sense here; fMP4/encrypted playlists end the stream.
//!
//! Each segment is downloaded whole before any of it is sent, so a segment that fails halfway is
//! retried from the next playlist without ever writing a partial segment twice.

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
const MAX_PLAYLIST: usize = 1024 * 1024;
/// Live TS segments are a few seconds long; 32 MiB leaves room for 4K at high bitrates.
const MAX_SEGMENT: usize = 32 * 1024 * 1024;
/// Bytes per message on the response body.
const SEND_SLICE: usize = 64 * 1024;
const MAX_TOKENS: usize = 64;
/// Some broadcaster origins refuse library user agents (403) and redirect to their CDN. The
/// engine already presents a browser agent to the catalog (`engine_profile`), so the same kind
/// of agent is used here.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36";
const MAX_REDIRECTS: u8 = 3;
/// Master playlists nest at most this deep.
const MAX_VARIANT_HOPS: u8 = 3;

pub fn enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("OUTPACE_HLS_AS_TS").is_ok_and(|v| v == "1"))
}

static TOKENS: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

/// Remember `manifest_url` behind an opaque token for `/ace/hlsts/{token}`.
pub fn register(manifest_url: &str) -> String {
    let token = hex::encode(rand::random::<[u8; 16]>());
    let mut guard = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() >= MAX_TOKENS {
        map.clear();
    }
    map.insert(token.clone(), manifest_url.to_owned());
    token
}

pub fn lookup(token: &str) -> Option<String> {
    TOKENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()?
        .get(token)
        .cloned()
}

/// Tunables; production uses [`Config::default`].
#[derive(Clone, Copy, Debug)]
struct Config {
    /// Destinations the origin may use. Public only in production.
    policy: FetchPolicy,
    /// Give up after this long without a single new segment.
    stall: Duration,
    /// Segments to start from on the first playlist (like a player joining live).
    start_back: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            policy: FetchPolicy::default(),
            stall: Duration::from_secs(45),
            start_back: 3,
        }
    }
}

/// The whole body (at most `cap` bytes) and the URL it finally came from, after redirects.
async fn fetch(
    url: &FetchUrl,
    config: &Config,
    cancel: &watch::Receiver<bool>,
    cap: usize,
) -> Option<(Vec<u8>, FetchUrl)> {
    let (mut body, final_url) = http_fetch::open_following(
        url,
        config.policy,
        LIMITS,
        cancel.clone(),
        USER_AGENT,
        MAX_REDIRECTS,
    )
    .await
    .ok()?;
    let mut out = Vec::new();
    loop {
        match body.next_chunk().await {
            Ok(Some(chunk)) => {
                out.extend_from_slice(&chunk);
                if out.len() > cap {
                    return None;
                }
            }
            Ok(None) => return Some((out, final_url)),
            Err(_) => return None,
        }
    }
}

/// The variant URI of a master playlist with the highest `BANDWIDTH`, or the last variant when
/// none declares one.
fn best_variant(text: &str) -> Option<&str> {
    let mut best: Option<(u64, &str)> = None;
    let mut pending: Option<u64> = None;
    for line in text.lines().map(str::trim) {
        if let Some(attrs) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            pending = Some(
                attrs
                    .split(',')
                    .find_map(|kv| kv.trim().strip_prefix("BANDWIDTH="))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
            );
        } else if !line.is_empty() && !line.starts_with('#') {
            if let Some(bandwidth) = pending.take() {
                if best.is_none_or(|(b, _)| bandwidth >= b) {
                    best = Some((bandwidth, line));
                }
            }
        }
    }
    best.map(|(_, uri)| uri)
}

/// The MPEG-TS byte stream of a live HLS origin. Ends when the client goes away, the origin
/// stops producing segments for 45 s, or the playlist is not usable.
pub fn stream(manifest_url: String) -> mpsc::Receiver<Result<Bytes, std::io::Error>> {
    stream_with(manifest_url, Config::default())
}

fn stream_with(
    manifest_url: String,
    config: Config,
) -> mpsc::Receiver<Result<Bytes, std::io::Error>> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let (_keep, cancel) = watch::channel(false);
        let Ok(mut playlist_url) = FetchUrl::parse_source(&manifest_url, config.policy) else {
            crate::alog!("[hls-ts] origin URL refused");
            return;
        };
        let mut last: Option<u64> = None;
        let mut last_progress = tokio::time::Instant::now();
        let mut variant_hops = 0;
        loop {
            if tx.is_closed() {
                return;
            }
            if last_progress.elapsed() > config.stall {
                crate::alog!("[hls-ts] origin produced no new segment; ending the stream");
                return;
            }
            let Some((body, base_url)) = fetch(&playlist_url, &config, &cancel, MAX_PLAYLIST).await
            else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let Ok(playlist) = Playlist::parse(&body, Duration::from_secs(60)) else {
                crate::alog!("[hls-ts] unsupported playlist");
                return;
            };
            if playlist.segments().is_empty() {
                let text = String::from_utf8_lossy(&body);
                let variant = best_variant(&text).map(str::to_owned).or_else(|| {
                    playlist
                        .references()
                        .iter()
                        .rev()
                        .find(|r| r.kind == ResourceKind::Playlist)
                        .map(|r| r.uri.clone())
                });
                match variant.and_then(|uri| base_url.join_reference(&uri, config.policy).ok()) {
                    Some(next) if variant_hops < MAX_VARIANT_HOPS => {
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
                None => segments.len().saturating_sub(config.start_back),
            };
            let mut wait = Duration::from_secs(1);
            for seg in &segments[start..] {
                let Some(reference) = playlist.references().get(seg.reference_index) else {
                    continue;
                };
                let Ok(url) = base_url.join_reference(&reference.uri, config.policy) else {
                    continue;
                };
                let Some((data, _)) = fetch(&url, &config, &cancel, MAX_SEGMENT).await else {
                    break; // retried whole from the next playlist
                };
                let data = Bytes::from(data);
                let mut at = 0;
                while at < data.len() {
                    let end = (at + SEND_SLICE).min(data.len());
                    if tx.send(Ok(data.slice(at..end))).await.is_err() {
                        return;
                    }
                    at = end;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

    /// A one-request-per-connection HTTP/1.1 origin serving `files` by path.
    async fn origin(files: Files) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let files = files.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let body = files.lock().unwrap().get(&path).cloned();
                    let head = match &body {
                        Some(b) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
                    };
                    let _ = socket.write_all(head.as_bytes()).await;
                    if let Some(b) = body {
                        let _ = socket.write_all(&b).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn media(first: u64, count: u64) -> Vec<u8> {
        let mut text = format!(
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:1\n#EXT-X-MEDIA-SEQUENCE:{first}\n"
        );
        for seq in first..first + count {
            text.push_str(&format!("#EXTINF:1.0,\nseg{seq}.ts\n"));
        }
        text.into_bytes()
    }

    fn segment(seq: u64) -> Vec<u8> {
        // Distinct bytes per segment; the content does not need to be real TS here.
        vec![seq as u8; 1000 + seq as usize]
    }

    fn test_config() -> Config {
        Config {
            policy: FetchPolicy {
                allow_non_global: true,
            },
            stall: Duration::from_secs(5),
            start_back: 3,
        }
    }

    async fn read_exact(
        rx: &mut mpsc::Receiver<Result<Bytes, std::io::Error>>,
        len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < len {
            let chunk = tokio::time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("stream stalled")
                .expect("stream ended")
                .unwrap();
            out.extend_from_slice(&chunk);
        }
        out
    }

    #[test]
    fn best_variant_takes_the_highest_bandwidth() {
        let master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100000,RESOLUTION=640x360\nlow.m3u8\n\
                      #EXT-X-STREAM-INF:RESOLUTION=1920x1080,BANDWIDTH=900000\nhigh.m3u8\n\
                      #EXT-X-STREAM-INF:BANDWIDTH=400000\nmid.m3u8\n";
        assert_eq!(best_variant(master), Some("high.m3u8"));
        assert_eq!(best_variant("#EXTM3U\n#EXTINF:1.0,\nseg.ts\n"), None);
    }

    #[tokio::test]
    async fn follows_the_best_variant_from_the_live_edge_and_appends_new_segments() {
        let files: Files = Arc::default();
        {
            let mut f = files.lock().unwrap();
            f.insert(
                "/master.m3u8".into(),
                b"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=100000\nlow.m3u8\n\
                  #EXT-X-STREAM-INF:BANDWIDTH=900000\nhigh.m3u8\n\
                  #EXT-X-STREAM-INF:BANDWIDTH=400000\nmid.m3u8\n"
                    .to_vec(),
            );
            f.insert("/high.m3u8".into(), media(1, 4));
            for seq in 1..=5 {
                f.insert(format!("/seg{seq}.ts"), segment(seq));
            }
        }
        let base = origin(files.clone()).await;
        let mut rx = stream_with(format!("{base}/master.m3u8"), test_config());

        // Joining live: the last three segments, in order.
        let expected: Vec<u8> = (2..=4).flat_map(segment).collect();
        assert_eq!(read_exact(&mut rx, expected.len()).await, expected);

        // The playlist advances: only the new segment follows.
        files
            .lock()
            .unwrap()
            .insert("/high.m3u8".into(), media(2, 4));
        let next = segment(5);
        assert_eq!(read_exact(&mut rx, next.len()).await, next);
    }

    #[tokio::test]
    async fn ends_when_the_origin_stops_producing_segments() {
        let files: Files = Arc::default();
        {
            let mut f = files.lock().unwrap();
            f.insert("/live.m3u8".into(), media(1, 1));
            f.insert("/seg1.ts".into(), segment(1));
        }
        let base = origin(files).await;
        let config = Config {
            stall: Duration::from_millis(300),
            ..test_config()
        };
        let mut rx = stream_with(format!("{base}/live.m3u8"), config);
        let first = segment(1);
        assert_eq!(read_exact(&mut rx, first.len()).await, first);
        let end = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the stream must end on its own");
        assert!(end.is_none());
    }

    #[tokio::test]
    async fn refuses_a_private_origin_under_the_production_policy() {
        let mut rx = stream_with("http://127.0.0.1:9/live.m3u8".into(), Config::default());
        let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("refusal must be immediate");
        assert!(end.is_none());
    }
}
