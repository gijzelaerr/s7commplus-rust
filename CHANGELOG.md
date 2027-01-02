# Changelog

## Unreleased

- A V1 SessionKey session with a password echoes a SystemOMS version above 704 as 704. An S7-1200 on FW V4.7
  reports 897 and refuses the password otherwise (gijzelaerr/s7commplus-python#353, which reports it for a CPU 1214C).
  Tested against the emulator only, not on a PLC.
- `station_name` reads the CPU's name in the TIA project and `network_parameters` the IP address, subnet mask, router and
  PROFINET device name of its interface X1, as s7commplus-python does.
- A type-safe BLOB with flags 0, which attribute 7921 of a PLC's CPU object is, decodes. It made a read of every
  attribute of that object fail.

## 0.4.0 (2027-01-02)

- The client asks the PLC for no ServerSession.Role. It asked for role 1, which TIA Portal uses, and
  an S7-1200 was reported to refuse one of the two while the other is connected
  (gijzelaerr/s7commplus-python#11). `ConnectOptions::session_role` asks for a role; 1 is the old behaviour.
- `read_identification` works on a CPU with no project loaded. Such a CPU answers the I&M1 to I&M3 reads with empty
  records, which was an error; their fields are now `None` (gijzelaerr/s7commplus-python#352).
- New, as in s7commplus-python (gijzelaerr/s7commplus-python#357 to #365):
  - `VarInfo::declared` and `SymbolicTag::declared` say whether a tag is retentive and what an HMI may do with it,
    `BlockType` has `Sfb` and `Sfc`, `ProgramObject::is_failsafe` and `BlockProperties::failsafe` mark safety
    blocks, and `program::find_block` finds a block by type and name or number.
  - `cycle_time`, `memory_usage` and `communication_limits`.
  - `take_snapshot` reads every value of a data block at once; `load_snapshot` and `reset_to_start_values` write a
    snapshot or the start values back. They need `ConnectOptions::session_role` 1, and no S7-1200 is known to accept
    them.
  - `text_lists`, `languages`, `alarm_texts` and `alarm_classes` read the texts the PLC holds, `Alarm::hmi` the class
    and priority of an alarm. `read_alarms_with` and `AlarmNotification::alarms_with` fill in the texts of text lists.
  - `program_structure` reads the folders the blocks are in.
  - `traces`, `stored_traces`, `create_trace`, `set_trace_enabled`, `delete_trace` and `delete_stored_trace`, and
    `create_block_watch`, `receive_block_watch_result` and `delete_block_watch`.
    Installing these jobs, and loading a snapshot with this library, has run on the emulator only, never on a PLC.
  - `s7commplus-cli` has commands for all of them, and `--session-role`.

  *Upgrade note:* `VarInfo`, `SymbolicTag`, `ProgramObject` and `BlockProperties` have a new field, which code that
  builds them must set, and a `match` on `BlockType` needs a `_` arm.
- Alarm texts of system diagnostics alarms, such as `@3W%d@`, are filled in, and `%x` shows a negative integer as the
  unsigned number of its bytes.
- An array with the flags 0x20 is read, as an S7-1500 sends its project languages.
- `browse` reads the type information of all data blocks in one request per 50
  blocks, where it sent a request for each.

## 0.3.0 (2026-12-25)

Breaking changes:

- Options are built with setters, so that new ones no longer break callers.
  *Upgrade note:* replace `ConnectOptions { password: Some("secret".into()), ..Default::default() }`
  by `ConnectOptions::new().password("secret")`, and the same for `TlsOptions` and
  `SubscriptionSettings`. The fields can still be read, and set on a `mut` value.
- The error enums (`Error`, `DecodeError`, `ValueError`, `CommentsError`, `PropertiesError` and both
  `BlobError`s) can get new variants. *Upgrade note:* a `match` on them needs a `_` arm, and
  one on `Error::ReturnValue { what, value }` needs `..`.
- `Error::source` gives the error behind a failure (`std::io::Error`, `DecodeError`, `ValueError`,
  `rustls::Error`), and every error type of the crate implements `core::error::Error`.
  *Upgrade note:* `Error::Protocol`, `Authentication`, `Tls`, `Integrity` and `Argument` hold an
  `error::Detail` instead of a `String`; it displays the same text, also from `message()`.
- TLS refuses to connect without `TlsOptions::ca` or `certificate_sha256`; before, it accepted any
  certificate. *Upgrade note:* set one of them. To accept any certificate anyway, for example to read the
  one to pin with `Client::peer_certificate_sha256`, set `accept_any_certificate(true)`. The CLI's `--tls`
  is now `--tls-insecure`.
- `Client::browse` and `refresh_tag_catalog`, and with them the first access by name, no longer
  reconnect by themselves when the connection is lost. *Upgrade note:* an S7-1200 on FW V4.1 resets the
  connection after the first symbolic read of a session; use `auto_reconnect(true)` for it.
  As for other reads, that does not reconnect while subscriptions depend on the session.

Fixes:

- The `Debug` output of `ConnectOptions` no longer shows the password.
- A connection or TLS session that the PLC closes is always `Error::Io`, so auto-reconnect works;
  a closed TLS session, and one found closed during a wait for a notification, was
  `Error::Protocol`.
- A reply that cannot be read or does not belong to the request, and a failed send, end the session
  (`is_connected` is false, the next auto-reconnecting read connects again). Before, every later
  request on it could fail.
- `TlsOptions::ca`: a PLC certificate that is itself listed in the file must name the host too, as
  the documentation said. *Upgrade note:* use `certificate_sha256` for a certificate that does not.
- A TLS record without application data no longer ends the session during a wait for a notification.
- `Client::connect` by host name tries every address of the name, not only the first.
- `Object::from_items` refuses objects nested deeper than 64 levels, which could overflow the stack.
- The timeout bounds a whole reply. It restarted with every read, so a reply that trickled in could
  hold a call for minutes.
- `IsoConnection::set_timeout` takes `&mut self` for it.
- A reply in several fragments whose later fragments each carry only an HMAC of their own is
  accepted from an S7-1200 only. S7-1500 controllers and S7-PLCSIM chain the HMACs of a reply, so
  theirs must.
  `FragmentVerifier::new` takes the key family.
- A read of many items or tags sends up to 8 of the requests it is split into at once instead of
  waiting for each reply. A script that sent the same requests to lab PLCs over a VPN read 800 tags
  5 to 7 times as fast from two S7-1500s and 2.6 times from an S7-1200.
  `ConnectOptions::max_parallel` changes the number; 1 is the old behaviour. Writes still go one at
  a time.
- A read of a byte range whose answer is not the size that was asked for fails with `Error::Protocol`
  instead of returning the bytes.

## 0.2.0 (2026-12-23)

- An S7-1200 that names no public key, as a CPU 1215C on FW V4.0 (6ES7 215-1HG40-0XB0) does, now
  connects: the client tries the bundled S7-1200 keys and signs with the key inside the SecurityKey
  blob, as s7commplus does (gijzelaerr/s7commplus-python#335). Checked on
  that CPU, read-only: the tag list and 20 tag values equal those of the Python client.
- The decoder oracle answers all 44 kinds of the s7commplus-lean conformance corpus (was 12).
- Fixed: SystemEvents of 17 to 19 bytes failed the reply; a SystemEvent between the fragments of a
  reply, or without its trailer, broke reassembly.
- Fixed: a read the PLC refused as a whole now fails each item with its return value; a write reply
  is refused unless it answers per item, and duplicate item numbers are a protocol error.
- Fixed: object and block names are UTF-8, then Latin-1 (s7commplus-python #326); a name sent as a
  BLOB is read; know-how protection follows the value (a zero WORD is unprotected).
- Fixed: a top-level Bool reads its optimized bit from the BitoffsetinfoFlags (s7commplus-python #310).
- Fixed: a standard zlib stream must end with its Adler-32, as `zlib.decompress` checks. The
  inflater is now zlib-exact on edge cases (own implementation; `miniz_oxide` is no longer used).
- Fixed: device strings are stripped like Python's `str.strip` (also 0x1C to 0x1F).
- Fixed: comment candidates keep the last value of a repeated attribute and the documents' order.
- Alarm texts sent as a struct are read, and a NULL alarm state reads as unknown.
- Password legitimation picks the new exchange for every S7-1200 G2, not only the order numbers
  ending in `50-0XB0`: the CPU 1216C/1217C G2 (`51-0XB0`) and every SIPLUS G2 got none at V4.2,
  so no password was sent. SIPLUS RAIL (`6AG2 ...`) order numbers are read too, and a
  SINUMERIK ONE (`6FC5 5xx`, `6FC5 317`) counts as an S7-1500, as s7commplus does
  (gijzelaerr/s7commplus-python#327).
- The device table holds every CPU of TIA Portal V21.1's catalog (348 entries, was 76).
- `browse()`, `list_datablocks` and `ProgramObject::is_datablock` include technology-object data
  blocks (ClassId 4600), such as a SpeedAxis. New: `program::class::TECHNOLOGY_OBJECT`,
  `program::class::is_datablock` and the variant `DataBlockKind::TechnologyObject`, which an
  exhaustive match needs an arm for.
- Fixed: when two lost subscriptions had the same old id, which can happen after a second
  reconnect, only one of them was recreated and the other was silently forgotten.
- The conformance corpus is that of s7commplus-lean v0.3.0.

## 0.1.0

The first release.

- Sessions over plain S7CommPlus V1, the V1 SessionKey handshake (S7-1200/1500 key families 00 and 01,
  with V3 HMAC frames and session-key renewal, and S7-PLCSIM's P-256 key family 03), and TLS (V2/V3) with certificate pinning or a CA.
- Password legitimation: legacy SHA-1, AES/OMS over TLS, and V1 SessionKey.
- `TlsOptions::key_log` writes the TLS secrets to `SSLKEYLOGFILE` for Wireshark.
- `s7commplus-cli … acceptance` runs the safe real-PLC checks and prints a Markdown report.
- Reads and writes of data blocks and the I/Q/M areas, batched to the PLC's limits.
- Symbolic access: `browse`, typed `read_value`/`write_value`, raw `read_tag`/`write_tag`, and program-change
  detection.
- Data subscriptions with credits, callbacks and an iterator. Alarm subscriptions, notifications and
  `read_alarms`.
- CPU state and STOP/RUN, the PLC clock, I&M identification, device info, block properties, program
  objects and TIA comments.
- `reconnect`, `resubscribe` and auto-reconnect for reads.
- A `no_std` + `alloc` codec core that passes the s7commplus-lean conformance corpus.
- `s7commplus-cli`.
