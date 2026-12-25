# rc-directory wire schema v1 (frozen at M2 start, 2026-11-16)

Code: `crates/rc-core/src/directory.rs` (types, signed bytes, constants), server `apps/rc-directory`, client `crates/rc-transport/src/directory.rs`.

The directory only maps `ShortId → {DeviceId, relay_url}`. It is not trusted: the viewer dials the `DeviceId` it returns as the expected TLS key, so a wrong `DeviceId` fails the iroh dial (timeout through the relay, or `UnknownIssuer` → `HostKeyMismatch`) before the host sees a connection or an OTP is tried. Video and input never pass through it.

## Endpoints

All bodies are JSON (`content-type: application/json`), request body ≤ 1 KiB, one request per connection.

| Request | 200 body | Errors |
|:--|:--|:--|
| `POST /v1/register` `{device_id, relay_url, ts, sig}` | `{short_id}` | 400 `bad_request`, 401 `stale_ts`, 401 `bad_signature`, 429 `rate_limited`, 500 `internal` |
| `GET /v1/lookup/{short_id}` (9 digits) | `{device_id, relay_url}` | 400 `bad_request`, 404 `not_found`, 429 `rate_limited`, 500 `internal` |

Every error body is `{"error": "<code>"}`.

Fields: `device_id` = 64 hex chars (Ed25519 public key = iroh `EndpointId` = `DeviceId`), `relay_url` = `http(s)://…` printable ASCII ≤ 256 bytes (the host's home relay), `ts` = unix seconds (u64), `sig` = 128 hex chars, `short_id` = u32 in 100000000..=999999999.

Deviation from PLAN §5: lookup has no `online` field. Unknown and offline both return the same `404 not_found` from the same single indexed query, so a lookup cannot tell "never registered" from "offline" and never returns the key of an offline device.

## Signature

`sig = Ed25519(device key, msg)`, verified with `verify_strict` against `device_id`:

```
msg = "rc-directory/v1/register\0"   (25 bytes, domain separation)
   || device_id                      (32 bytes, raw)
   || ts                             (u64 little endian)
   || len(relay_url)                 (u32 little endian)
   || relay_url                      (UTF-8)
```

`|server time − ts| ≤ 120 s`, else `stale_ts`. A captured request can be replayed inside that window. It only refreshes `last_seen` with the same relay URL.

## ShortId, heartbeat, online

- First valid register of a `DeviceId`: random unused 9-digit `ShortId` (CSPRNG). Every later register keeps it (stable per `DeviceId`) and updates `relay_url` and `last_seen`.
- Hosts re-register every 60 s (`HEARTBEAT`), after 10 s when a register fails.
- Online = `last_seen` within 180 s (`ONLINE_TTL`, 3 missed heartbeats).
- Rows not seen for 90 days (`PRUNE_AFTER`) are deleted when the next new ShortId is assigned; that device gets a new ShortId when it comes back.

## Rate limits (per minute, fixed window, in memory)

| Key | Limit |
|:--|:--|
| register per client IP | 20 (counted before parsing) |
| register per `DeviceId` | 4 (counted after a valid signature, so unsigned junk does not use up a device's limit) |
| lookup per client IP | 30 |
| lookup misses (404) per client IP | 10 |
| lookup misses (404) per IPv6 /48 (loose ceiling; one /64 uses at most 10) | 640 (`LOOKUP_MISSES_PER_SITE`) |
| new ShortIds per client IPv4 address or IPv6 /64 | 5 (`NEW_IDS_PER_NET`) |
| new ShortIds per IPv6 /48 (loose ceiling: ~26 M rows in 90 days; one /64 uses at most 5) | 200 (`NEW_IDS_PER_SITE`) |

IPv6 clients share one limit per /64. A /48 may start at most 4 096 distinct /64 budgets of each kind per minute (`NETS_PER_SITE`; repeat requests of a known /64 do not count, so one tenant of a shared /48 cannot use it up). At most 100 000 keys per minute. Every key counts against its client's aggregate (IPv6 /48, IPv4 /16). When the table is full:
- a new key of an aggregate holding 1 562 keys or more (`AGG_QUOTA`, 1/64 of the table) is refused (fail closed for that network only);
- any other new key always gets a slot: 6 250 keys (`EVICT_BATCH`) are evicted, from the aggregates holding the most keys first, and within those the furthest from their own limit (lowest count/limit) first.

The quota is 1/64 of the table, so a full table holds at least 64 aggregates' worth, and about 1 500 clients of one network keep their counts through a flood. Client IP = TCP peer. Only with `--trust-proxy` (off by default) and a loopback peer (the TLS proxy on the same machine) is the last `X-Forwarded-For` entry used instead; without the flag any local process could choose its own rate-limit key (SEC-NET-4).

### Residual limits

- Eviction can reset counts, including keys at their limit, in the heaviest aggregates. An attacker who fills the table from several networks can regain budget for some of its own keys. Light networks are evicted last.
- With the table full, a network over its quota gets no new keys until the minute ends. This hits a big shared network (CGNAT /16, ISP /48) only during a flood.
- A tenant with 40 or more /64s of a shared /48 (a /56, say) can use up that /48's new-ShortId ceiling. With 64 or more it can use up the miss ceiling. With 4 096 (a /52) it can use up the distinct-/64 budget. Nothing below the /48 tells tenants apart.
- IPv4 has no per-/16 request or miss ceiling, only the key quota. A wide IPv4 botnet can still enumerate ShortIds at 10 misses per address per minute. The defence is the ShortId space (900 M) and OTP / unattended auth.
- The ID space can still be filled by an attacker holding many /48s or IPv4 addresses. Pruning bounds this to 90 days of new IDs.
- All limits are in memory and per process. A restart resets them.

## Stored and logged

- SQLite table `devices(device_id BLOB PK, short_id INTEGER UNIQUE, relay_url TEXT, last_seen INTEGER)`. Index on `last_seen`. Nothing else: no IP, no name, no user data.
- stderr log lines: new ShortId assigned (`register: new short id N`), rate-limit refusals with their key (IP, /64 or /48, or DeviceId hex), DB errors. Successful lookups are not logged. Keep logs for 7 days (journald `MaxRetentionSec=7day` or logrotate `maxage 7`).

## Deployment

- `rc-directory --listen 127.0.0.1:8080 --db /var/lib/rc-directory/dir.sqlite3 --trust-proxy` serves plain HTTP. In production it **must** sit behind a TLS proxy on the same machine (for example Caddy `reverse_proxy 127.0.0.1:8080`). Set `X-Forwarded-For` from the proxy’s TCP client address, overwriting any client-supplied value, and enable `--trust-proxy`. Buffer request bodies before forwarding and enforce per-client connection limits at the proxy. Connections from the loopback proxy share the directory’s global connection limit. Without a proxy (or with other local services that can reach the port), leave `--trust-proxy` off.
- The relay is upstream `iroh-relay` (`cargo install iroh-relay --features server`) with its own TLS (ACME or manual certificate). Clients use only the relays listed in `relay_urls`, never n0's public relays or DNS/pkarr.
- Client config (`config.toml`): `relay_enabled = true`, `relay_urls = ["https://relay.example"]`, `directory_url = "https://dir.example"`.
