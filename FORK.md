# About this fork

A home fork of [Outpace](https://github.com/outpace-stream/outpace-engine), used daily on a home
Proxmox setup. It is based on upstream `main` at 1df37f3 (slightly ahead of v1.2.1). It is not
supported upstream. Fixes are being proposed there in #569, #570 and #571.

The commit message of the squashed commit below this one says everything is opt-in. That is wrong;
this file is the correct description.

## Always on (no variable needed)

- **HLS origin behind a loopback Ace engine** (`127.0.0.1/.../ace/...?infohash=` or `?id=`): the
  catalog entry plays that swarm or content id, as on the official engine. To detect it, a bare
  `infohash=` request to `/ace/getstream` asks the catalog first (about 0.4 s more).
- **Pieces already completed ahead of the cursor are never requested again.**
- **A stalled piece is never retried on the peer that already holds the request.**
- **A late inbound peer id is skipped** instead of being parsed as a frame length.
- **Diagnostics:** live startup trace in `/status` and `/ace/stat`, `/ace/stat` speeds in whole
  kB/s like the official engine, and "playing" only once media reaches a viewer.
- `http_fetch::open_following`: bounded redirects, each target re-admitted under the same policy,
  with an explicit User-Agent. Only the HLS-as-TS path below uses it.

## Opt-in (off unless set)

| Variable | Effect |
|---|---|
| `OUTPACE_HLS_AS_TS=1` | Serve a real HTTP(S) HLS origin as MPEG-TS through `/ace/getstream` |
| `OUTPACE_POOL_HAVE=1` | Announce each new piece to the pool peers, so Outpace uploads on the sockets it downloads from |
| `OUTPACE_ADOPT_INBOUND=1` | Use inbound peers as live upstreams (only those ahead of us). With it on, peers behind the pool cursor are kept and served instead of being dropped |
| `OUTPACE_ADOPT_LAG_PIECES=N` | Also adopt inbound peers up to N pieces behind our newest piece |
| `OUTPACE_RESUME_LAG_PIECES=N` | Keep upstreams up to N pieces behind instead of rejecting them |
| `OUTPACE_HEDGE_PIECES=N` | Duplicate the request for the N pieces after the cursor |

A ready-to-run binary and a `docker run` example are in the
[releases](https://github.com/Lukimator/outpace-engine/releases).
