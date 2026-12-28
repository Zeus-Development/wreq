# Viper's wreq fork: patch ledger of http2

This repository holds the Viper project's copies of the crates of its HTTP
stack, each on its own branch: `viper/wreq-0.16.1` carries
[wreq](https://github.com/0x676e67/wreq), `viper/wreq-proto-0.2.6` carries
[wreq-proto](https://github.com/0x676e67/wreq-proto) and
`viper/http2-0.5.20` (this branch) carries
[http2](https://github.com/0x676e67/http2), the HTTP/2 crate both build on.
Each `viper/*` branch carries a small set of generic patches on top of the
exact sources of a published release. Viper builds each crate from one
exact commit of its branch, through a Cargo `[patch.crates-io]` entry.

This file is the canonical ledger of this branch's patches. It holds the
verified base, one row and one section per patch, the rebase procedure and
the rebase and pin logs. Viper's own record of the fork (how the pins move,
the gate step that checks them, the cargo-deny source and the licence
obligations) is its ADR 0034, "The wreq fork".

Base: e7d8a70de1973f2d29b62e08c4d50f461e6c489a
Branch: viper/http2-0.5.20

## Rules

- **Branches.** One long-lived branch per crate and release,
  `viper/<crate>-<version>`. This branch starts at a root commit holding
  the exact tree of the commit the published crate names, without the
  upstream history (see "Base"). A `viper/*` branch is never force-pushed,
  and never deleted while any Viper revision pins a commit on it (a
  repository ruleset blocks both).
- **Markers.** Every changed hunk carries `VIPER-PATCH(<id>)` in a comment
  (`//` in Rust, `#` in TOML), with `<id>` matching `[a-z0-9-]+` and naming
  a row of the ledger below. The comment states the rule implemented or the
  problem fixed, with the specification where one exists. Every file that
  differs from the base, apart from this one, carries a marker. Viper's
  gate step `wreq-fork` fails when the marker ids in the pinned commit
  differ from the ledger ids, or when a changed file carries no marker.
- **Size.** Each patch is small (target at most 100 changed code lines) and
  self-contained, one commit per patch where possible.
- **Tests.** Every patch has tests in the fork (listed in its row) and a
  proof in Viper's gate: a named Viper test that must pass in the gate's
  run.
- **Upstream.** Each patch is generic and may be offered upstream; nothing
  goes to an upstream repository without the Viper owner's go-ahead for
  that specific draft. A patch is dropped when upstream releases an
  equivalent.
- **Licences.** http2 is MIT-licensed (`LICENSE`); patched files keep
  their notices, the licence file is unchanged, and each `VIPER-PATCH`
  marker records the change.
- **Commits** use the Viper owner's GitHub noreply identity.

## Base

The published crate names http2 commit
`5a9a1fe28154461318310e6044959c6dc8a60d17` (tag `v0.5.20`, "v0.5.20") of
`https://github.com/0x676e67/http2`, and was published from a clean
checkout. The branch does not carry that commit's history: GitHub's push
protection refuses it, because commits of 2017 in the history it shares
with hyperium/h2 hold a webhook URL in a `codecov.yml` that was deleted in
2018 and is not in the v0.5.20 tree. So the base is a root commit,
`e7d8a70de1973f2d29b62e08c4d50f461e6c489a`, whose tree is v0.5.20's own:
both have the git tree `c313ac421a4c858554e4043903b01b8ede295c31`
(`git rev-parse 'v0.5.20^{tree}'` in a clone of the upstream repository and
`git rev-parse 'e7d8a70d^{tree}'` here), so every file is upstream's, byte
for byte. The upstream commit stays the source of record. Verified on
2026-11-27:

| Crate | Published `.crate` SHA-256 (equals the crates.io index `cksum` and Viper's `Cargo.lock` checksum) | `.cargo_vcs_info.json` | Sources compared with the base |
| --- | --- | --- | --- |
| `http2` 0.5.20 | `92d3114be2f413b2e491e686b93a28cda30c355cffc8d091a57f8be4b1342896` | `sha1` `5a9a1fe28154461318310e6044959c6dc8a60d17`, not dirty, `path_in_vcs` empty | identical, byte for byte: the 67 packaged files that are not generated (`LICENSE`, `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, the 55 files under `src/`, the benches and examples), and `Cargo.toml.orig` equals the root `Cargo.toml`. Generated at packaging time and not compared: the normalized `Cargo.toml`, `Cargo.lock`, `.cargo_vcs_info.json` |

## Ledger

| Id | Reason | Register entry | Tests | Licence and upstream attribution | Upstream status |
| --- | --- | --- | --- | --- | --- |
| `h2-stream-priority` | each request's HEADERS frame carries its own RFC 9113 section 5.3.2 priority, chosen by the request's RFC 9218 urgency: a weight per urgency, an exclusive flag and a parent rule, in place of the one priority a connection gave every request | `adr:net-h2-priority-order` | fork: `tests/h2-tests/tests/viper_urgency_priorities.rs`; Viper: `viper-net::h2_priority urgency_priorities_set_each_headers_priority_and_parent` | MIT (Viper's own change) | candidate; never offered without the owner's approval |
| `h2-open-at-slot` | under `urgency_priorities`, a request waits with its caller for a free slot under the server's SETTINGS_MAX_CONCURRENT_STREAMS (RFC 9113 section 5.1.2), so it gets its stream id only then and the caller may hand over its most urgent one first, and each request's HEADERS priority (`h2-stream-priority`) is chosen when the frame is written, from the streams then open | `adr:net-h2-limit-order`, `adr:net-h2-pending-parent` (closed by it) | fork: `tests/h2-tests/tests/viper_open_at_slot.rs`; Viper: `viper-net::h2_priority at_the_limit_the_most_urgent_request_takes_the_free_slot_on_the_streams_then_open` | MIT (Viper's own change) | candidate; never offered without the owner's approval |
| `retire-quiet` | a client may retire a connection (`SendRequest::retire_handle`, a `Retire` that holds no reference to it): once no stream is open and no handle is left, a retired connection closes its transport without a GOAWAY frame, and streams open when it was retired go on to their end; a connection not retired still closes with a GOAWAY (`NO_ERROR`, RFC 9113 section 6.8) | none | fork: `tests/h2-tests/tests/viper_retire_quiet.rs`; Viper: `viper-net::retire a_retired_idle_h2_connection_closes_without_a_goaway` | MIT (Viper's own change) | candidate; never offered without the owner's approval |
| `h2-field-drop` | a response's or a trailer's field whose value has a control character other than NUL, CR and LF is dropped alone (RFC 9110 section 5.5), and a field that makes the message malformed (RFC 9113 section 8.2.1) fails its stream with `PROTOCOL_ERROR`, where either was an HPACK error that ended the connection; the dynamic table keeps such a field's entry (RFC 7541 section 2.3.2) | none | fork: `tests/h2-tests/tests/viper_field_drop.rs`; Viper: `viper-net::h2_fields a_control_character_drops_its_field_and_its_connection_lives` | MIT (Viper's own change) | candidate; never offered without the owner's approval |

## h2-stream-priority

http2 0.5.20 lets a client set one RFC 9113 section 5.3.2 priority, the
builder's `headers_stream_dependency`, which every request's HEADERS frame
carries, so a client could not tell a server which of its requests matter
more. With the patch a request may carry its RFC 9218 section 4.1 urgency,
`ext::Urgency` (0, the most urgent, to 7; 3 by default), in its
extensions, and `client::Builder::urgency_priorities` takes
`ext::UrgencyPriorities`: a weight for each urgency, whether the
dependency is exclusive, and the parent rule, `ext::UrgencyParent`:

- `Root`: every stream depends on stream 0;
- `NearestOpen`: a stream depends on the newest stream the connection
  opened, of those not closed, at the nearest urgency at or above its own
  (its own urgency first, then the next more urgent one), or on stream 0
  when there is none.

The connection keeps the streams it opened under `NearestOpen` with their
urgency, and drops those no longer stored or closed each time it opens
one. A request without an urgency takes the default one. Without the
option nothing changes: an urgency in a request's extensions is ignored,
and `headers_stream_dependency` applies as before. Stream ids, the order
of HEADERS frames and PRIORITY frames are unchanged.

## h2-open-at-slot

http2 gives a stream its id in `send_request` and queues it to open
(`pending_open`) until the server's concurrent stream limit leaves room.
`SendRequest::poll_ready` held a handle back only while its last stream
waited to open, and only when that stream would fill the limit counted
against the streams already opened, so one poll could hand several
requests over at the limit, each waiting with its id; and
`h2-stream-priority` chose each HEADERS frame's parent in `send_request`,
so a stream that waited could depend on one that had closed by the time
its frame was written, and a stream not yet written could be a parent.
Chrome creates a stream, gives it its id and chooses its parent only once
the limit leaves a slot (Chrome 158 measured by Viper's HTTP2-LAZY-STREAM-IDS-1
at limits of 2, 4 and 100 streams).

With `client::Builder::urgency_priorities` set:
- the connection counts the streams waiting to open, and
  `SendRequest::poll_ready` is Pending while the opened and waiting
  streams reach the server's advertised limit; it is woken when a sent
  stream closes, when the server's SETTINGS come and when the connection
  fails. A stream that takes the last free slot holds its handle until it
  opens, as one that fills the limit did. Before the server's first
  SETTINGS no limit applies: the handle takes every request, as before;
- each request's HEADERS priority, its weight and its `NearestOpen`
  parent, is chosen when `Prioritize::pop_frame` writes the frame, from
  the streams written before it and not closed (`Headers::set_priority`
  keeps the frame's other flags).

With or without the option, a handle whose last stream waits to open
waits with the slot's waiters, which `pop_pending_open` wakes when the
stream opens, and no longer in the stream's one `send_task`. The stream's
own user, its body's sender, takes that slot too, so when the body is sent
from another task (wreq-proto's `h2-pipe-sent`) one of the two wakes was
lost and the requests behind the stream, or its body, were never sent
(hyperium/hyper#3041). Fork tests:
`under_basic_a_waiting_stream_wakes_its_handle_then_its_body` and
`under_basic_a_waiting_stream_wakes_its_body_then_its_handle`.

Without the option nothing else changes. Below the limit the handle takes
every request at once, and the frames are those `h2-stream-priority`
wrote.

## retire-quiet

http2 closes a client connection left with no stream and no `SendRequest`
by sending a GOAWAY (`NO_ERROR`) and then closing its transport. A client
that retires its pooled connections at once, as a browser does when its
certificate verifier changes, closes them with no GOAWAY: its connection
just ends. With the patch, `SendRequest::retire_handle` gives a `Retire`, a
handle that holds a weak reference to the connection's shared state and so
never keeps the connection open. `Retire::retire` marks the connection
retired and wakes its task. Streams open at that moment go on to their end;
once none is left and no handle remains, the connection moves straight to
closing (its transport flushed and shut down) instead of queueing a GOAWAY.
A connection that was not retired closes as before, with its GOAWAY. A
`Retire` of a connection that is gone does nothing.

## h2-field-drop

http2 reads a field into `http`'s `HeaderName` and `HeaderValue` while it
decodes the header block, and took a name or value those refuse for an
HPACK error: it sent a GOAWAY, and every request on the connection failed.
RFC 9113 separates the two. A block that does not decompress is a
connection error (section 4.3); a field that decompresses but is not
allowed makes its message malformed, a stream error (sections 8.1.1 and
8.2.1). A control character other than NUL, CR and LF is not on section
8.2.1's list, and RFC 9110 section 5.5 leaves it to the recipient.

With the patch the decoder hands on such a field as
`hpack::Header::Unreadable`, with its bytes as received, and
`HeaderBlock::load` judges it:

- in a response or a trailer section, a field with a valid name and a value
  whose only fault is such a control character is dropped, and the message
  goes on. `HeaderValue` cannot hold the value, so it is not kept;
- every other one makes the message malformed: a NUL, CR or LF in the
  value, a name that is not valid (an uppercase letter among them), an
  unknown or unreadable pseudo-header, a `content-length` or a
  connection-specific field, and any such field in a request, whose
  recipient must not act on less than it was sent.

Such a field enters the dynamic table like any other when its
representation says so. Were it left out, each later index of the
connection would name another entry than the peer's. It counts toward the
header list's limits.

A malformed message whose block goes on in CONTINUATION frames is now read
to the block's end before its stream is reset. Before, the reset came with
the HEADERS frame, the next CONTINUATION frame was then unexpected and
ended the connection, and a fault before a field cut at the frame's end was
forgotten.

## Rebase procedure

1. A new http2 release gets a new branch, `viper/http2-<version>`, from
   the commit its published crate names, with an equalizing commit if it
   was published from a modified checkout; where GitHub refuses that
   commit's history, as for this branch, from a root commit holding its
   exact tree (the same git tree hash). The base verification above is
   repeated.
2. Each patch is applied again as its own commit, its markers kept, and
   dropped if upstream has an equivalent.
3. `cargo test -p h2-tests`, `cargo test --features unstable --lib` and
   the fork tests pass; this file gets the new `Base:`, `Branch:`,
   verification, ledger and a rebase-log line.
4. A Viper task moves the pin; Viper's gate step `wreq-fork` checks it.

## Rebase log

| Date | From | To | Conflicts | Effort |
| --- | --- | --- | --- | --- |
| none yet | | | | |

## Pin log

| Viper task | Commit | Change |
| --- | --- | --- |
| WREQ-FORK-4 | the last commit of this range | the branch, the base and the patch `h2-stream-priority` |
| HTTP2-LAZY-STREAM-IDS-1 | the last commit of this range | the patch `h2-open-at-slot` |
| NET-CERT-VERIFIER-FLUSH-1 | the last commit of this range | the patch `retire-quiet` |
| NET-H2-HEADER-CTL-1 | the last commit of this range | the patch `h2-field-drop` |
