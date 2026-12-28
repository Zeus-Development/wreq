# Viper's wreq fork: patch ledger of wreq-proto

This repository holds the Viper project's copies of two crates from two
upstream repositories, each on its own branch: `viper/wreq-0.16.1` carries
[wreq](https://github.com/0x676e67/wreq) and `viper/wreq-proto-0.2.6` (this
branch) carries [wreq-proto](https://github.com/0x676e67/wreq-proto). Each
`viper/*` branch carries a small set of generic patches on top of the exact
sources of a published release. Viper builds each crate from one exact
commit of its branch, through a Cargo `[patch.crates-io]` entry.

This file is the canonical ledger of this branch's patches. It holds the
verified base, one row and one section per patch, the rebase procedure and
the rebase and pin logs. Viper's own record of the fork (how the pins move,
the gate step that checks them, the cargo-deny source and the licence
obligations) is its ADR 0034, "The wreq fork".

Base: 9c455ff8314574efc9d2feb1f50fa0a9e0e3459e
Branch: viper/wreq-proto-0.2.6

## Rules

- **Branches.** One long-lived branch per crate and release,
  `viper/<crate>-<version>`, created at the commit the published crate names
  and, where the crate was published from a modified checkout, one commit
  that makes the crate's tree equal to the published sources (the base
  below). A `viper/*` branch is never force-pushed, and never deleted while
  any Viper revision pins a commit on it (a repository ruleset blocks both).
- **Markers.** Every changed hunk carries `VIPER-PATCH(<id>)` in a comment
  (`//` in Rust, `#` in TOML), with `<id>` matching `[a-z0-9-]+` and naming a
  row of the ledger below. The comment states the rule implemented or the
  problem fixed, with the specification where one exists. Every file that
  differs from the base, apart from this one, carries a marker. Viper's gate
  step `wreq-fork` fails when the marker ids in the pinned commit differ
  from the ledger ids, or when a changed file carries no marker.
- **Size.** Each patch is small (target at most 100 changed code lines) and
  self-contained, one commit per patch where possible.
- **Tests.** Every patch has tests in the fork (listed in its row) and a
  proof in Viper's gate: a named Viper test that must pass in the gate's run.
- **Upstream.** Each patch is generic and may be offered upstream; nothing
  goes to an upstream repository without the Viper owner's go-ahead for that
  specific draft. A patch is dropped when upstream releases an equivalent.
- **Licences.** wreq-proto is Apache-2.0-licensed (`LICENSE`); patched files
  keep their notices, the licence file is unchanged, and each `VIPER-PATCH`
  marker is also the notice of change that Apache-2.0 section 4(b) asks for.
- **Commits** use the Viper owner's GitHub noreply identity.

## Base

The branch starts at wreq-proto commit
`6481a17b03abaf205a88b39a0f8dd6c5e3b07033` ("chore(deps): bump
actions/checkout from 6 to 7 (#29)"), which the published crate names. The
crate was published from a modified checkout of that commit
(`.cargo_vcs_info.json` says `"dirty": true`), so the base is the next
commit, which makes the tree under `wreq-proto/` equal to the published
sources. Verified on 2026-10-24:

| Crate | Published `.crate` SHA-256 (equals the crates.io index `cksum` and Viper's former `Cargo.lock` checksum) | `.cargo_vcs_info.json` | Sources compared with the base |
| --- | --- | --- | --- |
| `wreq-proto` 0.2.6 | `cb4d829f0427a5064829976fe790641ca21abb1d83d844812baf022dc0bdf2db` | `sha1` `6481a17b03abaf205a88b39a0f8dd6c5e3b07033`, `"dirty": true`, `path_in_vcs` `wreq-proto` | identical, byte for byte: `LICENSE` and the 33 files under `src/`, and `Cargo.toml.orig` equals `wreq-proto/Cargo.toml`; `cargo package` at the base gives the published normalized `Cargo.toml`. `README.md` differs: the repository's file is a symbolic link to the root `README.md`, and the published file holds only the link's text (`../README.md`). Generated at packaging time and not compared: the normalized `Cargo.toml`, `Cargo.lock`, `.cargo_vcs_info.json` |

The equalizing commit changes, from `6481a17b`: the workspace version (0.2.5
to 0.2.6) and tokio requirement (1.52.3 to 1.53.1) in the root `Cargo.toml`;
the `http2` (0.5.16 to 0.5.20) and dev `h2` (0.4.6 to 0.4.18) requirements in
`wreq-proto/Cargo.toml`, with its published CRLF line ends;
`current_max_send_streams` and `current_max_recv_streams` on the HTTP/2
connection (`src/conn/http2.rs`, `src/proto/http2/client.rs`); and
`src/lock.rs`'s line ends (CRLF, as published). `wreq-rt`, the repository's
other package, keeps its own version and is not built from this fork.

## Ledger

| Id | Reason | Register entry | Tests | Licence and upstream attribution | Upstream status |
| --- | --- | --- | --- | --- | --- |
| `header-count-growth` | a response head with more fields than the parser's default slots is parsed again with more slots; only the head's size bounds it (RFC 9110 and RFC 9112 set no field-count limit) | `adr:net-header-fidelity` (its field-count part) | fork: `src/proto/http1/role.rs` `viper_patch_tests`; Viper: `viper-net::fetch a_heads_size_bounds_it_and_not_its_field_count` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner |
| `content-length-values` | differing `Content-Length` values get their own parse error, told apart from an unreadable value (RFC 9112 section 6.3) | `adr:net-content-length-parse` | fork: `src/proto/http1/role.rs` `viper_content_length_tests`; Viper: `viper-net::fetch differing_content_length_values_are_told_from_an_unreadable_one` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner |
| `response-bytes` | an HTTP/1 request whose connection fails before the response head is complete (an end of stream, a failed read or a failed write) learns whether any response byte had arrived, an informational response or part of the head, so a client can tell an unanswered request from a partly answered one when it decides on an automatic retry (RFC 9112 section 9.3.1, RFC 9110 section 9.2.2) | none | fork: `tests/viper_response_bytes.rs`; Viper: `viper-net::resend basic_resends_only_before_any_response_byte` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner |
| `h2-informational` | the HTTP/2 client hands each interim (1xx) response, `103 Early Hints` among them, to the request's `on_informational` callback in the order received and before the final response, as the HTTP/1 client does (RFC 9110 section 15.2, RFC 9113 section 8.1) | `adr:net-early-hints` | fork: `tests/viper_h2_informational.rs`; Viper: `viper-net::early_hints http2_early_hints_reach_the_response_in_order` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner |
| `h2-priority-order` | the HTTP/2 client sends the requests it holds most urgent first (RFC 9218 section 4.1's urgency; the order sent within one), so their streams open, and their HEADERS frames go out, in that order with ascending ids (RFC 9113 section 5.1.1); and `Http2Options::urgency_priorities` passes http2's per-request HEADERS priority (`h2-stream-priority`) on | `adr:net-h2-priority-order` | fork: `tests/viper_h2_priority_order.rs`; Viper: `viper-net::h2_priority held_requests_are_written_most_urgent_first` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner's approval |
| `h2-connect-refused-stream` | the HTTP/2 client hands the stream of a `CONNECT` the server answered with a status other than 200 to the caller in the response's extensions (`ext::RefusedConnect`), so a client can end its half with an empty `DATA` frame carrying `END_STREAM` when its request goes on, or reset it with `CANCEL` when nothing is left for the refused tunnel (RFC 9113 sections 5.1, 7 and 8.5); neither, the stream stays as before | none | fork: `tests/viper_h2_connect_refused_stream.rs`; Viper: `viper-net::proxy_h2 a_preconnects_407_stream_is_cancelled_and_a_requests_is_ended` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner's approval |
| `h2-pipe-sent` | the HTTP/2 client pipes each request it sends at once (its body, its response or its error), even when http2's handle is not ready for another, so a request at the server's concurrent stream limit never waits for a free slot to send its body or to learn its connection ended (needed by http2's `h2-open-at-slot`) | `adr:net-h2-limit-order` (closed with it) | fork: `tests/viper_h2_pipe_sent.rs`; Viper: `viper-net::h2_priority a_connection_closing_at_the_limit_has_its_requests_sent_again` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner's approval |
| `h2-retire` | an HTTP/2 client connection's `SendRequest::retire` retires it through http2's `retire-quiet` (branch `viper/http2-0.5.20`): requests already sent go on to their end, and once none is left and every handle is dropped the connection closes without a GOAWAY frame; a connection not retired keeps its GOAWAY (RFC 9113 section 6.8) | none | fork: `tests/viper_h2_retire.rs`; Viper: `viper-net::retire a_retired_idle_h2_connection_closes_without_a_goaway` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner's approval |
| `head-field-drop` | with `ignore_invalid_headers_in_responses`, an HTTP/1 response head loses only the field lines the parser cannot read (a control character, no colon), and still fails for a line whose loss could move the message's end (one that names `Content-Length` or `Transfer-Encoding`, or a folded line the caller does not allow; RFC 9112 sections 5.2, 6 and 11.1) or that gives a field the caller requires (`Http1Options::required_fields_in_responses`) | none | fork: `src/proto/http1/role.rs` `viper_head_field_drop_tests`; Viper: `viper-net::head_fields a_head_whose_framing_is_in_doubt_is_refused` | Apache-2.0 (Viper's own change) | candidate; never offered without the owner's approval |

## header-count-growth

`Client::parse` (`src/proto/http1/role.rs`) parses a response head into a
fixed number of slots: 100 inline ones, or the count the caller set with
`Http1Options::max_headers`. A head with more fields failed with
`TooManyHeaders`, reported as a head that is too large. With the patch, when
the caller set no count, the head is parsed again with twice the slots, up
to the most fields its bytes can hold (a field takes at least three bytes),
so the read buffer's limit is what bounds it. A head with more fields than
an `http::HeaderMap` holds fails as too large (`try_reserve`,
`try_append`) instead of panicking. The 100 inline slots stay, so an
ordinary response allocates nothing more. A count set by the caller still
bounds the head. Trailers keep their count limit.

## content-length-values

`Client::decoder` refused a response head whose `Content-Length` values
differ, and one whose value is not a number, with one error,
`invalid content-length parsed`. RFC 9112 section 6.3 (item 5) makes both
invalid framing, and both stay errors; the patch gives differing numbers
their own error, `differing content-length values parsed`, with the
predicate `Error::is_parse_content_length_differ`. A list of identical
values is still accepted, as before.

## response-bytes

The HTTP/1 client reported a connection that ended, or failed to read or
write, before the response head was complete with the same error whether
or not part of a response had arrived: an end of stream after a partial
head was an incomplete message, as was one with no byte at all. RFC 9112
section 9.3.1 and RFC 9110 section 9.2.2 leave automatic retries to the
client, which needs to know whether the server had begun to answer. With
the patch, `Error::received_response_bytes` says whether any byte had
arrived for the head being read: part of the final head, an informational
(1xx) response, or empty lines before a head. `Buffered` records that a
read returned bytes while a head was parsed, cleared once a head is
complete; `Conn::on_read_head_error` sets it on a failed head read (before
the leading empty lines are dropped), and `Dispatcher::poll_catch` on every
other failure delivered in place of a response (a failed write, say). It is
false for every HTTP/2 error; for an error after the head (a body's) it has
no meaning. Nothing else changes: the error's kind, cause and message stay
as they were.

## h2-informational

The HTTP/2 client (`src/proto/http2/client.rs`) never asked http2 for a
stream's interim responses: http2 0.5.20 keeps them on the stream for
`ResponseFuture::poll_informational`, and its `poll_response` skips them, so
a `103 Early Hints` over HTTP/2 reached no caller while the HTTP/1 client
called the request's `on_informational` callback. With the patch the
dispatch takes the callback from the request, as the HTTP/1 client does,
and the response future hands it each interim response before it polls for
the final one, in the order received. A request without a callback gets
its final response as before.

## h2-priority-order

http2 gives a stream its id when the request is sent (`send_request`), and
a client opens its streams in ascending id order (RFC 9113 section 5.1.1),
so the order in which the HTTP/2 client (`src/proto/http2/client.rs`)
sends requests is the order of their HEADERS frames; it sent them in the
order they reached its channel. With the patch, each time it looks for a
request it takes every request the channel holds and keeps each after the
held ones of the same or a lower urgency value (http2's `ext::Urgency`
from the request's extensions, RFC 9218's default 3 without), and sends
the most urgent first, in the order sent within one urgency. At the
server's concurrent stream limit the request sent last waits to open with
its id, and those after it wait, held or in the channel, and are ordered
with the held ones when it opens; a more urgent request that comes after
that one still follows it. When the dispatch ends, a held request comes
back with its message, as one left in the channel does, so the client may
send it again on another connection. A connection whose requests carry no
urgency sends them as before.
`Http2Options::urgency_priorities` (and its builder method) hands http2's
`client::Builder::urgency_priorities` its value, and `wreq_proto::http2`
re-exports `Urgency`, `UrgencyParent` and `UrgencyPriorities`. The
workspace builds http2 from Viper's fork (the branch `viper/http2-0.5.20`,
its root `Cargo.toml`'s `[patch.crates-io]`); a Viper build takes http2
from its own entry at the same rev.

## h2-pipe-sent

After sending a request, the HTTP/2 client (`src/proto/http2/client.rs`)
asks http2's handle whether it may send another. When the answer was
Pending it kept the request just sent and piped it (its body to the
stream, its response or error to the caller) only once the handle was
ready. Upstream, that meant until the request's own stream opened. With
http2's `h2-open-at-slot` the handle waits for a free slot under the
server's concurrent stream limit, so a request that took the last slot
sent no body until another stream closed (a request whose server waits
for its body never completed), and when the connection ended it was
dropped with the dispatch ("runtime dropped the dispatch task") instead
of failing with the connection's error. With the patch the request just
sent is piped at once, and the client still waits for the handle before
taking the next request. A request piped before its stream opens sends
its body once the stream has capacity, after it opens. Under any
profile, a request with a body that waits to open behind the server's
limit then has two tasks waiting on its stream, the dispatch and the body's
sender; http2's `h2-open-at-slot` keeps their wakes apart
(hyperium/hyper#3041), proven here under Basic by
`h2_under_basic_a_request_queued_behind_a_waiting_post_is_sent` and
`h2_under_basic_a_waiting_post_sends_its_body_when_a_request_follows`.

## h2-connect-refused-stream

The HTTP/2 client (`src/proto/http2/client.rs`) keeps a `CONNECT`'s send
half beside its response future, so that a 200 turns the stream into the
upgraded tunnel. On any other status it dropped that half. The server's
answer may end its own half (a 407 is a HEADERS frame with END_STREAM),
but the client's stays open, and once nothing refers to the stream http2
resets it with `CANCEL`. The caller held only the response's receive
half, so it could neither close the stream gracefully nor reset it at a
moment of its choosing. With the patch the send half goes into the
response's extensions as `ext::RefusedConnect` (new,
`src/ext/refused_connect.rs`), once, from any clone:
- `end` sends an empty `DATA` frame with `END_STREAM`, so a stream the
  server already ended closes with no reset, as a browser's does when the
  request that met a proxy's 407 goes on with credentials on a new stream;
- `cancel` resets the stream with `RST_STREAM` `CANCEL`, as for a
  connection opened ahead of any request that meets a proxy's 407.
Neither called, the stream is as before: open while its response or a
clone of the handle is kept, and reset by http2 with `CANCEL` once nothing
refers to it, so a caller that does neither sees no change. A 200 is
unchanged.

## h2-retire

A client that retires its pooled connections at once, as a browser does when
its certificate verifier changes, closes them with no GOAWAY. http2's
`retire-quiet` gives the handle that does it (`http2::client::Retire`, taken
from its `SendRequest`), which wreq-proto's own HTTP/2 `SendRequest` hid:
its client task holds http2's handle. With the patch, the handshake takes
the connection's `Retire` before the client task starts, and each
`SendRequest` (clones too) carries it, holding no reference to the
connection; `SendRequest::retire` passes it on. The workspace builds http2
from that branch's `retire-quiet` commit.

## head-field-drop

The parser's `ignore_invalid_headers_in_responses` skips each field line it
cannot read, and fails only for a NUL or a CR without its LF. It also skips
the lines of a folded field, and a `Content-Length` or `Transfer-Encoding`
that a stray byte damaged, so the message's end moved without an error. With
the patch, `Client::parse` (`src/proto/http1/role.rs`) parses a head
strictly first and reads it again with the caller's configuration only when
that fails on a field; `unsafe_to_drop` then fails the head when a skipped
line names one of the two framing fields, when it gives a field of the new
`Http1Options::required_fields_in_responses` (none by default; a browser
names those that protect the page), or when a line starts with whitespace and
the caller does not allow folding. A head without a bad line is parsed once,
as before, and a caller that leaves the option off sees no difference.

## Rebase procedure

1. A new wreq-proto release gets a new branch, `viper/wreq-proto-<version>`,
   from the commit its published crate names, with an equalizing commit if
   it was published from a modified checkout; the base verification above is
   repeated.
2. Each patch is applied again as its own commit, its markers kept, and
   dropped if upstream has an equivalent.
3. `cargo test -p wreq-proto` and the fork tests pass; this file gets the new
   `Base:`, `Branch:`, verification, ledger and a rebase-log line.
4. A Viper task moves the pin; Viper's gate step `wreq-fork` checks it.

## Rebase log

| Date | From | To | Conflicts | Effort |
| --- | --- | --- | --- | --- |
| none yet | | | | |

## Pin log

| Viper task | Commit | Change |
| --- | --- | --- |
| V16d-3a | `ebb0c589afdb82f559df4000e6e26052f7daeb7f` | the branch, the base and the patches `header-count-growth` and `content-length-values` |
| NET-RESEND-2 | the last commit of this range | the patch `response-bytes` |
| WREQ-H2-PRIORITY-1 | the last commit of this range | the patch `h2-informational` |
| WREQ-FORK-4 | the last commit of this range | the patch `h2-priority-order` |
| HTTP2-LAZY-STREAM-IDS-1 | the last commit of this range | the patch `h2-pipe-sent`, and the workspace's http2 at the http2 branch's `h2-open-at-slot` |
| NET-H2-PROXY-407-STREAM-KEPT-1 | the last commit of this range | the patch `h2-connect-refused-stream` (with `end`) |
| NET-CERT-VERIFIER-FLUSH-1 | the last commit of this range | the patch `h2-retire`, and the workspace's http2 at the http2 branch's `retire-quiet` |
| NET-HTTP1-HEAD-CTL-1 | the last commit of this range | the patch `head-field-drop` |
