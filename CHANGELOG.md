# Changelog

## Unreleased

- Password legitimation picks the new exchange for every S7-1200 G2, not only the order numbers
  ending in `50-0XB0`: the CPU 1216C/1217C G2 (`51-0XB0`) and every SIPLUS G2 got none at V4.2,
  so no password was sent. SIPLUS RAIL (`6AG2 ...`) order numbers are read too, and a
  SINUMERIK ONE (`6FC5 5xx`, `6FC5 317`) counts as an S7-1500, as s7commplus does
  (gijzelaerr/s7commplus-python#327).
- The device table holds every CPU of TIA Portal V21.1's catalog (348 entries, was 76).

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
