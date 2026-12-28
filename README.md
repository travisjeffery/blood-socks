# blood-socks

A pure-Blood, zero-`unsafe`, Sans-I/O wire codec and handshake state machine library for SOCKS5
(RFC 1928 / RFC 1929), HAProxy PROXY Protocol v1/v2 (including TLVs, SSL sub-TLVs, and Castagnoli
CRC-32C), and HTTP `CONNECT` (RFC 9110 §9.3.6 / RFC 7617 Basic auth), paired with an optional
TCP/UDP network adapter (`socks.net`).

> [!WARNING]
> **Pre-alpha software (Blood 0.0.22).** Blood's `std.crypto.ct_eq` (used for constant-time
> credential comparisons) and toolchain are early pre-alpha and **unaudited**. Note also that
> RFC 1929 SOCKS5 username/password authentication and HTTP `Proxy-Authorization: Basic` transmit
> credentials in cleartext unless tunneled over an encrypted transport (such as TLS or SSH) — do
> not expose unencrypted proxy authentication to untrusted networks.

## Install

Requires Blood `0.0.22` (`blood --version`).

Add the capability-free core package (`socks`, `caps: []`) to your Blood project:

```sh
blood pkg add github:travisjeffery/blood-socks@v0.1.0
blood pkg lock
```

If you also want the TCP/UDP network adapter (`socks.net`, `caps: [.Clock, .Net]`):

```sh
blood pkg add github:travisjeffery/blood-socks@v0.1.0 --path pkg/net
blood pkg lock
```

## Usage

All examples below are compiled and verified by [examples/src/main_tests.blood](examples/src/main_tests.blood)
and [examples/src/main.blood](examples/src/main.blood).

### Pure Sans-I/O SOCKS5 Handshake (`socks`, `caps: []`)

Drive `Socks5ClientHandshake` and `Socks5ServerHandshake` over any byte transport without
requiring network or clock capabilities:

```blood
let target: socks.Target = socks.Target.new(socks.TargetAddr.domain("api.example.com")?, 443u16)
let client: socks.Socks5ClientHandshake = socks.Socks5ClientHandshake.new(
    .Connect,
    target.clone(),
    .UsernamePassword { username: "alice", password: "secret" },
)?
let server: socks.Socks5ServerHandshake = socks.Socks5ServerHandshake.new(.RequireUsernamePassword)

assert server.feed(client.drain_tx().view_of())? == .SendReady
assert client.feed(server.drain_tx().view_of())? == .SendReady
match server.feed(client.drain_tx().view_of())? {
    .Authenticate(creds) => {
        assert socks.verify_credentials(creds, "alice", "secret")
        server.accept_auth()?
    }
    _ => assert false,
}
assert client.feed(server.drain_tx().view_of())? == .SendReady
match server.feed(client.drain_tx().view_of())? {
    .RequestReady(req) => {
        assert req.target == target
        server.accept_request(socks.Target.new(socks.TargetAddr.ipv4(127u8, 0u8, 0u8, 1u8), 1080u16))?
    }
    _ => assert false,
}
assert client.feed(server.drain_tx().view_of())? is .Established(_)
```

### HAProxy PROXY Protocol v1/v2 with TLVs & CRC-32C (`socks.proxy_proto`, `caps: []`)

```blood
let header: socks.proxy_proto.Header = socks.proxy_proto.Header.v2_ipv4(
    .Stream,
    std.sys.Ipv4Addr.from_octets([203u8, 0u8, 113u8, 42u8]),
    std.sys.Ipv4Addr.from_octets([198u8, 51u8, 100u8, 10u8]),
    54321u16,
    443u16,
    [.Authority("edge.example.com"), .Alpn(b"h2")],
)
let wire: Vec<u8> = socks.proxy_proto.encode_v2_with_crc32c(header)?
match socks.proxy_proto.decode(wire.view_of())? {
    .Complete(decoded, consumed) => {
        assert consumed == wire.len()
        assert decoded.authority() == .Some("edge.example.com")
        assert decoded.crc32c_value() is .Some(_)
    }
    .Incomplete(_) => assert false,
}
```

### HTTP `CONNECT` Request & Response (`socks.http_connect`, `caps: []`)

```blood
let req: socks.http_connect.ConnectRequest = socks.http_connect.ConnectRequest {
    target: socks.Target.new(socks.TargetAddr.domain("db.internal")?, 5432u16),
    auth: .Some(socks.http_connect.BasicAuth { username: "ops", password: "top:secret" }),
}
let req_wire: Vec<u8> = socks.http_connect.encode_request(req)?
assert socks.http_connect.decode_request(req_wire.view_of())? == .Complete(req, req_wire.len())

let ok_wire: Vec<u8> = socks.http_connect.encode_response(socks.http_connect.ConnectResponse.ok())?
match socks.http_connect.decode_response(ok_wire.view_of())? {
    .Complete(resp, _) => assert resp.is_success(),
    .Incomplete(_) => assert false,
}
```

### TCP/UDP Network Adapter (`socks.net`, `caps: [.Clock, .Net]`)

See [examples/src/main.blood](examples/src/main.blood) for a complete runnable loopback program
exercising `connect_via_socks5` / `accept_socks5_handshake`, `send_proxy_header` /
`read_proxy_header`, and `connect_via_http_proxy` / `accept_http_connect` with linear `Tunnel`
socket cleanup.

## API Overview

### `socks` (`src`, `caps: []`)

Pure Sans-I/O codecs and handshake state machines with zero host capabilities and zero `unsafe`:

- **Core SOCKS5 types & codecs (`namespace socks`):**
  - `DecodeStatus<T>` (`.Complete(T, u64)`, `.Incomplete(u64)`), `TargetAddr` (`Ipv4`, `Ipv6`, `Domain`),
    `Target` (`new`, `from_socket_addr`, `to_socket_addr`, `unspecified_v4`, `authority`),
    `validate_domain`, `AuthMethod`, `Command` (`Connect`, `Bind`, `UdpAssociate`), all nine RFC 1928 §6
    `ReplyCode`s, `ClientGreeting`, `ServerSelection`, `UserPassRequest`, `UserPassReply`, `Request`,
    `Reply`, `UdpHeader`, `UdpPacket`, `constant_time_eq`, `verify_credentials`, and typed `socks.Error`.
  - Streaming wire encoders/decoders: `encode_client_greeting`, `decode_client_greeting`,
    `encode_server_selection`, `decode_server_selection`, `encode_user_pass_request`,
    `decode_user_pass_request`, `encode_user_pass_reply`, `decode_user_pass_reply`,
    `encode_request`, `decode_request`, `encode_reply`, `decode_reply`, `encode_udp_header`,
    `decode_udp_header`, `encode_udp_packet`, `decode_udp_packet`.
- **SOCKS5 handshake state machines (`namespace socks`):**
  - `Socks5ClientHandshake` (`new`, `phase`, `selected_method`, `wants_write`, `drain_tx`, `feed`,
    `leftover`, `take_leftover`), `ClientAuth`, `ClientPhase`, `ClientEvent`.
  - `Socks5ServerHandshake` (`new`, `phase`, `selected_method`, `wants_write`, `drain_tx`, `feed`,
    `accept_auth`, `reject_auth`, `accept_request`, `reject_request`, `leftover`, `take_leftover`),
    `ServerAuthPolicy` (`NoAuth`, `RequireUsernamePassword`, `PreferUsernamePassword`), `ServerPhase`,
    `ServerEvent`.
- **HAProxy PROXY Protocol v1/v2 (`namespace socks.proxy_proto`):**
  - `Header` (`v1_tcp4`, `v1_tcp6`, `v1_unknown`, `v2_local`, `v2_ipv4`, `v2_ipv6`, `v2_unix`,
    `authority`, `alpn`, `crc32c_value`, `ssl`, `unique_id`, `netns`), `Version`, `Command`,
    `AddressFamily`, `TransportProtocol`, `ProxyAddress`, `Tlv` (`Alpn`, `Authority`, `Crc32c`,
    `Noop`, `UniqueId`, `Ssl`, `Netns`, `Custom`), `SslInfo`, `SslSubTlv` (`Version`, `Cn`,
    `Cipher`, `SigAlg`, `KeyAlg`, `Group`, `SigScheme`, `Custom`), `crc32c`, `Error`.
  - Streaming codecs: `detect_version`, `encode`, `decode`, `encode_v1`, `decode_v1`, `encode_v2`,
    `encode_v2_with_crc32c`, `decode_v2`.
- **HTTP `CONNECT` (`namespace socks.http_connect`):**
  - `ConnectRequest`, `ConnectResponse` (`ok`, `proxy_auth_required`, `error`, `is_success`,
    `is_auth_required`, `header`, `proxy_authenticate`), `Header`, `BasicAuth`, `Error`.
  - Streaming codecs & auth helpers: `parse_authority`, `encode_request`, `decode_request`,
    `encode_response`, `decode_response`, `encode_basic_auth`, `decode_basic_auth`,
    `verify_basic_auth`.

### `socks.net` (`pkg/net`, `caps: [.Clock, .Net]`)

- **Linear stream wrapper:** `linear struct Tunnel` (`new`, `buffered_len`, `buffered`,
  `take_buffered`, `send`, `send_timeout`, `recv`, `recv_timeout`, `recv_socks5_reply`,
  `shutdown_write`, `into_parts`, `close`) — enforces compile-time socket cleanup and drains any
  coalesced post-handshake bytes before reading from the socket.
- **SOCKS5 over TCP & UDP:** `linear struct Socks5Connection`, `socks5_client_handshake`,
  `connect_via_socks5`, `AcceptedSocks5`, `accept_socks5_handshake`, `send_socks5_udp`,
  `recv_socks5_udp`.
- **PROXY Protocol over TCP:** `send_proxy_header`, `ProxyHeaderRead`, `read_proxy_header`.
- **HTTP `CONNECT` over TCP:** `linear struct HttpConnectConnection`, `http_connect_handshake`,
  `connect_via_http_proxy`, `AcceptedHttpConnect`, `accept_http_connect`.
- **Errors:** typed `socks.net.Error` (`Socks`, `ProxyProto`, `HttpConnect`, `HttpProxyAuthRequired`,
  `HttpProxyRejected`, `UnexpectedEof`, `Timeout`, `Io`).

## Architecture & Capabilities

| Workspace Member | Package | Capabilities | Purpose |
| --- | --- | --- | --- |
| `.` | `socks` | `[]` | Capability-free Sans-I/O codecs and handshake state machines |
| `pkg/net` | `socks.net` | `[.Clock, .Net]` | Optional timeout-aware TCP/UDP client and server adapter |
| `examples` | `socks_examples` | `[.Clock, .Net, .Scheduler, .Stdio]` | Runnable loopback demonstration binary |

Key design properties:

- **Zero `unsafe`:** All workspace packages run in safe Blood with no `provide { std.Unsafe }` and no C FFI.
- **Incremental streaming & leftover preservation:** Every wire decoder returns `DecodeStatus<T>`
  (`.Complete(value, consumed)` or `.Incomplete(min_bytes_needed)`), never failing spuriously on
  1-byte TCP reads and always returning the exact consumed byte count so pipelined application
  bytes (such as a TLS ClientHello or HTTP request) remain intact.
- **Strict framing & resource bounds:** Enforces PROXY Protocol v1's 107-byte limit, strict CRLF
  line endings, non-leading-zero ports/IPv4 octets, HTTP `CONNECT` 16 KiB header ceiling
  (`MAX_HEADER_BYTES`), duplicate `Host` / `Proxy-Authorization` / `PP2_TYPE_CRC32C` rejection,
  and domain/authority URI-delimiter validation.
- **Credential safety:** `UserPassRequest`, `ClientAuth`, and `BasicAuth` implement custom
  `std.Show` that always redacts `password` as `"<REDACTED>"`; credential verification uses
  non-short-circuiting `std.crypto.ct_eq`; `Socks5ClientHandshake` rejects auth-downgrade
  selections when `allow_no_auth` is `false`.
- **RFC 1928 §6 `BIND` support:** `Socks5ClientHandshake` delivers the first `BIND` reply (bound
  listening address) on `.Established(reply)`; after sharing that address with the remote peer,
  receive the second reply with `decode_reply` (or `Tunnel.recv_socks5_reply` in `socks.net`).

## Testing

Run all checks, lints, tests, and example builds with Blood `0.0.22`:

```sh
blood check
blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test
blood build socks_examples.main -o /tmp/blood_socks_examples
/tmp/blood_socks_examples
```

What is covered in v0.1.0 (44 tests across all 3 workspace packages):

- **Unit & RFC/spec vector tests (`src/*_tests.blood`):** RFC 1928 method negotiation, requests,
  all nine reply codes, IPv4/IPv6/domain targets, UDP relay headers/packets, RFC 1929
  username/password boundaries and password redaction, HAProxy PROXY Protocol v1 spec §2.1 vectors
  (including the 107-byte worst case and strict rejections), v2 binary vectors (LOCAL/IPv4/IPv6/Unix,
  all TLVs and all seven SSL sub-TLVs, RFC 3720/4960 Castagnoli CRC-32C vector `0xE3069283` and
  single-bit-flip detection), RFC 9110 §9.3.6 HTTP `CONNECT` and RFC 7617 Basic auth reference
  vector (`Aladdin:open sesame`), and Sans-I/O client/server state-machine tests (1-byte trickle,
  pipelining, auth downgrade resistance, `BIND` two-reply flow, and invalid-phase guards).
- **`pkg/verify` property tests, fuzzing & model checking (`src/prop_tests.blood`):** randomized
  round-trip and incremental-prefix properties for all three wire protocols and the SOCKS5
  client/server handshake, 300-trial arbitrary-byte and signature-prefixed no-panic fuzzing across
  every decoder and state machine, and exhaustive `verify.Model` state-space exploration proving
  SOCKS5 handshake method-negotiation, terminal-synchronization, and no-downgrade invariants.
- **Loopback network & example tests (`pkg/net/src/tcp_tests.blood`, `examples/src/main_tests.blood`):**
  live loopback TCP/UDP tests for SOCKS5 (`NoAuth`, RFC 1929 auth failure, request denial, `BIND`
  two-reply flow, UDP relay datagrams), PROXY Protocol v1/v2 with coalesced payloads, HTTP
  `CONNECT` (`403`, `407` -> Basic Auth -> `200`), timeout/EOF handling, linear `Tunnel`
  pre-buffered draining, and compile-and-run verification of every README snippet and the runnable
  example binary.

## License

MIT License — Copyright (c) 2026 Travis Jeffery. See [LICENSE](LICENSE).
