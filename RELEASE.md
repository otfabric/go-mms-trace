# go-mms-trace Releases

## v0.5.7

**Date:** 2026-12-26
**Previous release:** v0.5.6

No library code changes.

### Changed

- Built on go-mms v1.28.2 (was v1.28.1) and go-iec61850 v1.39.1 (was v1.38.1), the library and `mmstracectl`. They change when `Close` of a client returns, and the APDU length of R-GOOSE and R-SV; go-mms-trace uses neither.
- `mmstracectl` is built on go-mms-trace v0.5.6 (was v0.5.5).


---

## v0.5.6

**Date:** 2026-12-24
**Previous release:** v0.5.5

No library code changes.

### Changed

- Built on go-iec61850 v1.38.1 (was v1.38.0), the library and `mmstracectl`. It changes which setting group an error names when a server model is built from SCL, which go-mms-trace does not do.
- `mmstracectl` is built on go-mms-trace v0.5.5 (was v0.5.4).

---

## v0.5.5

**Date:** 2026-12-22
**Previous release:** v0.5.4

No library code changes.

### Changed

- Built on go-mms v1.28.1 (was v1.26.0) and go-iec61850 v1.38.0 (was v1.36.0), the library and `mmstracectl`. They fix GHSA-gv32-c6h7-69c6, GHSA-wm37-c7cq-89w6 and GHSA-xc3p-9vpr-xvc7 (go-mms) and GHSA-g46p-j3mx-gfc3 and GHSA-47cr-rr9r-h75r (go-iec61850), all in their servers, which go-mms-trace does not run: it only decodes. An application that also serves gets the fixed versions. The files of `mms.DecodeTSDU`, `goose.Decode` and `sv.Decode` are unchanged, so what a capture decodes to is the same.
- `mmstracectl` is built on go-mms-trace v0.5.4 (was v0.5.3).
- The repository moves to otfabric/engineering policy 1.11 (checker v1.11.2).

---

## v0.5.4

**Date:** 2026-12-09
**Previous release:** v0.5.3

### Changed

- Built on go-mms v1.26.0 (was v1.20.0) and go-iec61850 v1.36.0 (was v1.31.0); go-cotp v1.4.4 follows. go-mms v1.21.0 to v1.26.0 change its client and server (bounds on callbacks, the Authorizer, per-source shares, transport `Close` and `Shutdown`), not `DecodeTSDU`, `DecodePDU` or the `Captured*` types; go-iec61850 v1.32.0 to v1.36.0 do not change `goose.Decode` or `sv.Decode`. What a capture decodes to is the same.
- `mmstracectl` is built on go-mms-trace v0.5.3 (was v0.4.8), go-mms v1.26.0 and go-iec61850 v1.36.0.

---

## v0.5.3

**Date:** 2026-12-05
**Previous release:** v0.5.2

No library code changes.

### Changed

- Bumps go-mms to v1.20.0 (was v1.18.0), which fixes GHSA-933x-v2w2-8wqf, the library and `mmstracectl` (ARCHITECTURE.md's dependency table names it). An application that builds on go-mms-trace now gets go-mms v1.20.0 or later. go-iec61850 stays at v1.31.0; `mmstracectl` stays on go-mms-trace v0.4.8.

### Consumer assessment

go-mms v1.19.0 and v1.20.0 change how a go-mms client and server end an association and where they run application code (go-mms RELEASE.md v1.19.0 and v1.20.0). go-mms-trace decodes captured traffic with `mms.DecodeTSDU` and the GOOSE and SV decoders and uses no client, server or listener, so its output is unchanged: the golden files and the expected results of the public captures pass unchanged. What its tests see, which record associations with a real go-mms client and server:

- `Close` and `Abort` drain within `DialOptions.DrainTimeout` and `Close` waits for the Conclude-Response at most `DialOptions.ConcludeTimeout` (5 s each by default), and neither sends a PDU on an association that already ended. The recorders end each association on a live one after `FlushObservations`, whose meaning (a completion barrier) is kept, so the recorded units are the same.
- Each client send is bounded by `DialOptions.SendTimeout` (5 s by default). The recorded PDUs are small and local; none comes near it.
- `Server.Shutdown` returns within `ServerOptions.DrainTimeout` (5 s by default), also with `context.Background()` as the recorders call it.
- The server's log records and security events reach their handler on a goroutine of the server. The tests read neither.

---

## v0.5.2

**Date:** 2026-12-04
**Previous release:** v0.5.1

No library code changes.

### Changed

- Built on go-mms v1.18.0 (was v1.16.0) and go-iec61850 v1.31.0 (was v1.25.2), the library and `mmstracectl` (ARCHITECTURE.md's dependency table now names them). Those releases change how a go-mms client and a go-iec61850 subscriber call application code (go-mms RELEASE.md v1.17.0 and v1.18.0, go-iec61850 RELEASE.md v1.26.0 to v1.31.0). The library decodes captured traffic with `mms.DecodeTSDU` and the GOOSE and SV decoders (`goose.Decode`, `sv.Decode`) and uses no client, server or subscriber, so its output is unchanged: the golden files and the expected results of the public captures pass unchanged. `mmstracectl` stays on go-mms-trace v0.4.8.

### Testing

- The tests that record an association with a go-mms client wait for the client's `RawHook` observations (`Client.FlushObservations`) before they call `Close` or `Abort`: go-mms v1.18.0 delivers them on a goroutine of its own, and `Close` and `Abort` drop what is still queued behind an observation being delivered when they are called (go-mms RELEASE.md v1.18.0). Without the wait, a slow run lost the later units and `TestAnalyzeAssociation`, `TestAnalyzeEdges`, `TestAnalyzeTraceEnds` and `TestDefaultMaxBytesBudget` failed.
- The same recorders put each request before its answer (`requestsFirst`): both directions now share one queue, so a response can be observed before the request it answers when the two cross (go-mms RELEASE.md v1.18.0), and the generated capture listed the answer first. Requests and answers pair by PDU kind and invoke ID; a reject answers the confirmed request it names. Test: `TestRequestsFirst`.

---

## v0.5.1

**Date:** 2026-12-04
**Previous release:** v0.5.0

No library code changes.

### Changed

- Built on go-mms v1.16.0 (was v1.14.0), the library and `mmstracectl` (go-mms RELEASE.md, v1.15.0 and v1.16.0). Those releases fix GHSA-ch8g-43r6-prr8 in go-mms's `iso.Listener` and change how its client and server wait for application code. go-mms-trace decodes captured traffic with `mms.DecodeTSDU` and the GOOSE and SV decoders and uses neither the listener nor a client or server, so its output is unchanged (the golden files and the expected results of the public captures pass unchanged). An application that builds on go-mms-trace now gets go-mms v1.16.0 or later. go-iec61850 stays at v1.25.2; `mmstracectl` stays on go-mms-trace v0.4.8.

---

## v0.5.0

**Date:** 2026-12-04
**Previous release:** v0.4.9

### Breaking

No exported identifier is added or removed. The behaviour below changes.

- **The default bound on the capture read is 143,165,576 bytes (about 136 MiB), counted after decompression (was 16 GiB), in the library (`Options.MaxBytes`, `DefaultMaxBytes`) and in `mmstracectl` (`--max-bytes` 0, `MMSTRACECTL_MAX_BYTES`).** The default is derived from a documented memory budget of 4 GiB for the `Result`, divided by the measured 30 bytes of result per byte of capture (SECURITY.md), so that the memory of a result is bounded at the defaults. Who notices: an application that leaves `Options.MaxBytes` at zero, and a user of `mmstracectl` without `--max-bytes`, reading captures larger than about 136 MiB after decompression (for example an hour of one Sampled Values stream, about 2.5 GiB). `Analyze` now returns the result up to the limit with an error wrapping `ErrLimit`, and `mmstracectl` prints what was read up to the limit and exits 3, where both read the whole capture before. To restore the previous behaviour, set the bound explicitly: `Options{MaxBytes: 16 << 30}` in the library, `--max-bytes 17179869184` for `mmstracectl`. To read larger captures with a known memory budget, set it to about a thirtieth of the memory the result may take (API.md, cmd/mmstracectl/README.md).
- **The error of an input past `Options.MaxBytes` names the limit:** `trace: capture beyond a limit: more than N bytes after decompression (MaxBytes)` (was `... more than N bytes`). It still wraps `ErrLimit`; only code that matches the text instead of using `errors.Is` notices. `mmstracectl` prints this text once it is built on this release.

### Changed

- `mmstracectl` sets its default bound itself (143,165,576 bytes, as `DefaultMaxBytes`), since it is still built on go-mms-trace v0.4.8; when it moves to v0.5.0 or later it takes the library's constant.
- The default and how to raise it are documented in API.md, ARCHITECTURE.md (limits table), SECURITY.md, LIMITATIONS.md, README.md, cmd/mmstracectl/README.md and cmd/mmstracectl/docs/exitcodes.md. New tests: `TestDefaultMaxBytesBudget` (`trace`): at the defaults a gzip capture that unpacks past `DefaultMaxBytes` ends with `ErrLimit` at the limit, and a normal capture is read whole; `TestDefaultMaxBytes` (`mmstracectl`): without `--max-bytes` the same kind of capture is printed up to the limit and the command exits 3.

---

## v0.4.9

**Date:** 2026-11-30
**Previous release:** v0.4.8

No library code changes.

### Changed

- `mmstracectl` is built on go-mms-trace v0.4.8 (was v0.4.7), with go-mms v1.14.0 and go-iec61850 v1.25.2 as in v0.4.8. The library code of the two versions is the same, so the command's output does not change. v0.4.8's `mmstracectl` already ran on those libraries; this release only records the matching go-mms-trace version in its module. `mmstracectl` does not use go-iec61850's `rsession` (R-GOOSE/R-SV), so users see no difference.

---

## v0.4.8

**Date:** 2026-11-30
**Previous release:** v0.4.7

No library code changes.

### Changed

- Built on go-iec61850 v1.25.2 (was v1.25.1), the library and `mmstracectl` (go-iec61850 RELEASE.md, v1.25.2). go-iec61850 v1.25.2 only changes when `rsession.Transport.Stats` counts a frame (`Received` before `Recv` can return it, `Sent` before the write; final values unchanged) and requires go-mms v1.14.0, which go-mms-trace already uses. go-mms-trace does not use `rsession` (R-GOOSE/R-SV sessions): it decodes captured traffic with `mms.DecodeTSDU` and the GOOSE and SV decoders, so its output is unchanged and users see no difference (the golden files and the expected results of the public captures pass unchanged).
- `mmstracectl` of this release is built on go-mms-trace v0.4.7 (was v0.4.6) with go-iec61850 v1.25.2; the library code of v0.4.7 and v0.4.8 is the same.

---

## v0.4.7

**Date:** 2026-11-30
**Previous release:** v0.4.6

No library code changes.

### Changed

- `mmstracectl` is built on go-mms-trace v0.4.6 (was v0.4.5), with go-mms v1.14.0 and go-iec61850 v1.25.1 as in v0.4.6. The library code of the two versions is the same, so the command's output does not change. v0.4.6's `mmstracectl` already ran on those libraries; this release only records the matching go-mms-trace version in its module.

---

## v0.4.6

**Date:** 2026-11-30
**Previous release:** v0.4.5

No library code changes.

### Changed

- Built on go-mms v1.14.0 (was v1.13.0) and go-iec61850 v1.25.1 (was v1.25.0), the library and `mmstracectl` (go-mms RELEASE.md, v1.14.0; go-iec61850 RELEASE.md, v1.25.1). go-mms v1.14.0 only adds `ServerOptions.LegacyServiceUnknown`, an option of its server's metrics and log labels; go-iec61850 v1.25.1 has no library code changes. go-mms-trace decodes captured traffic with `mms.DecodeTSDU` and the GOOSE and SV decoders and uses neither, so its output is unchanged (the golden files and the expected results of the public captures pass unchanged).
- `mmstracectl` of this release is built on go-mms-trace v0.4.5 with the libraries above; the library code is the same as in v0.4.6.

---

## v0.4.5

**Date:** 2026-11-30
**Previous release:** v0.4.4

No library code changes.

### Changed

- `mmstracectl` is built on go-mms-trace v0.4.4 (was v0.4.3), with go-mms v1.13.0 and go-iec61850 v1.25.0 as in v0.4.4. The library code of the two versions is the same, so the command's output does not change. v0.4.4's `mmstracectl` already ran on those libraries; this release only records the matching go-mms-trace version in its module.

---

## v0.4.4

**Date:** 2026-11-30
**Previous release:** v0.4.3

No library code changes.

### Changed

- Built on go-mms v1.13.0 (was v1.12.0) and go-iec61850 v1.25.0 (was v1.24.0), the library and `mmstracectl` (go-mms RELEASE.md, v1.13.0; go-iec61850 RELEASE.md, v1.25.0). Those releases add decision points and security events to the MMS and IEC 61850 servers and change how their server and client callbacks end; go-mms-trace decodes captured traffic with `mms.DecodeTSDU` and the GOOSE and SV decoders and uses none of that, so its output is unchanged (the golden files and the expected results of the public captures pass unchanged). go-mms's new `Service` values for InitializeJournal and GetDomainAttributes are metrics labels of its client and server and do not reach the trace.
- `mmstracectl` of this release is built on go-mms-trace v0.4.3 with the libraries above; the library code is the same as in v0.4.4.
- CI: the release workflow uses the shared `go-package-release.yml` and `go-binary-release.yml` at v3.9.0 (was v3.8.0), which refuse release notes marked as a draft.

---

## v0.4.3

**Date:** 2026-11-29
**Previous release:** v0.4.2

No library code changes.

### Changed

- Built on go-iec61850 v1.24.0 (was v1.23.1) and go-mms v1.12.0 (was v1.11.1) (go-iec61850 RELEASE.md, v1.24.0; go-mms RELEASE.md, v1.12.0). go-mms-trace decodes captured traffic and does not use the client report path these releases change, so its output is unchanged.

---

## v0.4.2

**Date:** 2026-11-16
**Previous release:** v0.4.1

No library code changes.

### Changed

- Built on go-iec61850 v1.23.1 (was v1.23.0), go-mms v1.11.1 (was v1.11.0), go-cotp v1.4.2 (was v1.4.1) and go-tpkt v1.2.2 (was v1.2.1) (go-iec61850 RELEASE.md, v1.23.1; go-mms RELEASE.md, v1.11.1; go-cotp RELEASE.md, v1.4.2; go-tpkt RELEASE.md, v1.2.2). With them fewer allocations per COTP data segment and TPKT packet (a segment of at most 8192 octets and a packet of at most 8196 octets reuse the buffer of the previous one, and a TSDU of one segment is returned without a copy); nothing changes on the wire or in the API.
- CI: the documentation check runs docsync v0.4.0 (was v0.3.x).

---

## v0.4.1

**Date:** 2026-11-15
**Previous release:** v0.4.0

`mmstracectl` is built on go-mms-trace v0.4.0 (was v0.3.5), with go-mms v1.11.0 and go-iec61850 v1.23.0. The library is unchanged from v0.4.0.

### mmstracectl

- **Names of a capture are written as printable text.** In text and CSV output every control character of a name (the C0 set, DEL, the C1 set) and every byte that is not UTF-8 is written as `\xNN`; JSON output escapes DEL and the C1 set as `\u007f` to `\u009f` besides what it escaped before. A name is one cell of one row in every format. Output without such characters is the same as before; to get a name's exact value, read JSON. A CSV cell that starts with `=`, `+`, `-` or `@` is written as it is.
- `--max-bytes` (`MMSTRACECTL_MAX_BYTES`): the most bytes of a capture read, after decompression; 0 is the library's default of 16 GiB. A capture past the limit is printed up to it, then the command exits 3, like a damaged one.
- `--status uncertain`, and `uncertain` in the listings and counts.
- `info`: `uncompressed_bytes` and `bad_timestamps` in JSON; in text the size line of a gzip capture reads `gzip, N bytes (M uncompressed)`, and a `bad timestamps` line appears when there are any.
- Everything the library changed in v0.4.0 now applies to the command: the pairing and framing across capture loss, the limits with their defaults, and the cause kept in read errors (see v0.4.0 below).

---

## v0.4.0

**Date:** 2026-11-14
**Previous release:** v0.3.7

The analysis takes what a capture lost into account when it frames and pairs, bounds the input as a whole, and keeps the cause of a read error in the error it returns. The exported API grows: `Options.MaxBytes`, `Options.MaxInterfaces`, `Options.MaxSections` and `Options.MaxAssembly` with their `Default…` constants, `ErrLimit`, `StatusUncertain`, `File.UncompressedBytes` and `File.BadTimestamps`. Nothing exported is removed or changed.

### Breaking

No exported identifier breaks. The behaviour below changes; each entry says how to keep the previous behaviour where that is possible.

- **A response paired across a capture loss has the status `uncertain`.** A response is paired with the held request of its invoke ID as `ok`, `error` or `reject` only when the capture holds everything the two sides sent between the two. It is `uncertain` (`StatusUncertain`) when bytes or PDUs of the requesting direction were lost in between, or the responder had acknowledged bytes of the requester that the capture does not hold, or bytes of the responding direction were lost that the requester had not acknowledged when it sent the request: the response may then answer a later request with the same invoke ID that was not captured (API.md, ARCHITECTURE.md section 5). `Request`, `Response`, the times and the frames are set as before. Code that switches on `Transaction.Status` sees a seventh value. To classify as before: map `uncertain` by `Response.Kind` (`confirmed-response` to `ok`, `confirmed-error` to `error`, `reject` to `reject`). None of the committed captures has such a pair.
- **The capture read is bounded: 16 GiB, counted after decompression** (`Options.MaxBytes`, `DefaultMaxBytes`). A capture that goes on past it ends the analysis with the result so far and an error wrapping the new `ErrLimit`, which is not `ErrCorrupt`. To read without a bound: `Options{MaxBytes: math.MaxInt64}`.
- **A pcapng input is bounded to 65,536 interfaces and 65,536 sections** (`Options.MaxInterfaces`, `Options.MaxSections`). A further interface is skipped with the packets captured on it (`File.SkippedBlocks`); a further section ends the analysis with `ErrLimit`. To read without these bounds: set both to `math.MaxInt`. The reader also keeps at most 16 MiB of interface and section option text, which the `Result` never held.
- **Incomplete TPKT frames and TSDUs are bounded to 64 MiB over all connections** (`Options.MaxAssembly`). Beyond it the direction that has waited longest gives up what it holds: its TSDU counts in `TSDUErrors`, the bytes of its frame in `TPKTResync`. To hold without this bound: `Options{MaxAssembly: math.MaxInt}`. A TSDU that passes `MaxTSDU` is let go when it passes the limit and counted when it ends, as before.
- **TPKT framing where a direction is not synchronised** (after a gap, after bytes that are no TPKT header, at the start of a stream captured from its middle): a TPKT header is accepted when the COTP TPDU behind it decodes, and otherwise costs one byte, so that a frame inside the bytes it claims is found. On such captures PDUs are found that were passed over, `Counters.TPKTResync` is higher and `Counters.COTPErrors` lower: `COTPErrors` now counts frames of a synchronised direction only. Of the committed captures, 16 public ones (the ITI "MMS specific commands") change in these two counters only (for example `cotp_errors` 2 to 0, `tpkt_resync` 17 to 36); no association, transaction or report of any committed capture changes. There is no option for the previous framing.
- **GOOSE state numbers at the top of their range**: retransmissions of the state with stNum 4294967295 are no state change, and the step from 4294967295 to 1 is one (`Changes`), not `stNum decreased`. Streams that do not reach that number are reported as before.
- **A pcapng time that does not fit in 64 bits of nanoseconds** (after 2262-04-11 or before 1677-09-21, with the interface's resolution and offset) leaves its packet without a time, counted in `File.BadTimestamps`; its transactions and reports have time 0.
- **IP fragments**: every fragment of a datagram lies within the length its last fragment gives. A last fragment that ends before fragments already held is counted as `fragment_bad`, and its datagram is given up.

### Added

- `Options.MaxBytes`, `Options.MaxInterfaces`, `Options.MaxSections`, `Options.MaxAssembly`; `DefaultMaxBytes`, `DefaultMaxInterfaces`, `DefaultMaxSections`, `DefaultMaxAssembly`; `ErrLimit`; `StatusUncertain`; `File.UncompressedBytes` (the size of the capture as read, after decompression) and `File.BadTimestamps`.
- A limits table with the reason for each default, the bytes the pipeline holds when every limit is reached, and the work a packet costs (ARCHITECTURE.md section 2); the memory a result takes for each byte of capture, measured (SECURITY.md).
- Fuzz targets for the stages that keep state between packets, fed with sequences: `FuzzDefragSequence` (IP fragments, checked against the reassembly rule), `FuzzSegments` (TCP segments), `FuzzFramer` (the ISO framing with pieces, holes and other bytes). `FuzzAnalyze` and the reader targets check what they return.
- A test for every limit that measures allocation, live heap or counted steps against a budget, boundary tables for the numeric fields, the contract test matrix, and benchmarks of `Analyze`, the reader and the TCP stage (TESTING.md sections 5 to 7).
- A nightly workflow: every fuzz target for 5 minutes, the tests of both modules on linux/386, `TestOnePacketLoss` over every packet of the committed captures, the benchmarks once.

### Changed

- go-mms v1.11.0 (was v1.10.0) and go-iec61850 v1.23.0 (was v1.22.0). The decoding of captures is unchanged: the new releases change servers, clients and the ISO transport, which this module does not use, and every committed capture gives the same result.
- The error of `Analyze` keeps its cause: an error wrapping `ErrCorrupt` also wraps what the reader reported (the error of the caller's `io.Reader`, `gzip.ErrChecksum`), and a read error before the format is known wraps `ErrFormat` and that error. More `errors.Is` matches; none is removed. ERRORS.md says when an error is worth another read.
- `Options.MaxPacket` above the 32 bits a record length has bounds nothing (the reader takes it as the largest length).
- The caller owns the `Result` and everything reachable from it (API.md): `Association.CallingTSAP` and `CalledTSAP` are copies.
- Memory and work: a record or block is read in steps, so a length the input does not hold is not allocated; a held TCP segment is let go when it is delivered; the scratch of a GOOSE stream (every pair of numbers seen, a count per second) is let go before `Analyze` returns; the connection that gives up a hole at the total out-of-order budget is chosen in a number of steps that does not depend on the connections tracked; TCP sequence distances are compared as 32-bit numbers on every platform.
- AGENTS.md names the otfabric-policy version CI runs (v1.6.1).

---

## v0.3.7

**Date:** 2026-11-14
**Previous release:** v0.3.6

No API change.

### Changed

- go-mms v1.10.0 (was v1.9.3), go-iec61850 v1.22.0 (was v1.20.2), go-cotp v1.4.1 (was v1.3.0) and go-tpkt v1.2.1 (was v1.1.0). Decoding is stricter: go-mms v1.10.0 decodes Data to at most 64 nesting levels, limits a Write request's listOfData to 65,536 elements and refuses an object identifier subidentifier with a leading 0x80 octet, and go-iec61850 v1.22.0 refuses an SV `svID` or `datSet` longer than 129 octets. A TSDU or SV frame outside these bounds is now counted in `TSDUErrors` or `SVErrors`; the server, client and SCL limits of the new releases are not used by this module.
- `mmstracectl` is built on go-mms-trace v0.3.5, go-mms v1.10.0 and go-iec61850 v1.22.0.

---

## v0.3.6

**Date:** 2026-11-14
**Previous release:** v0.3.5

No API change.

### Changed

- go-mms v1.9.3 (was v1.9.2) and go-iec61850 v1.20.2 (was v1.20.1). go-mms v1.9.3 bounds counts, indexes and REAL exponents when they are decoded (go-mms RELEASE.md, v1.9.3); the go-iec61850 library code is unchanged.
- `mmstracectl` is built on go-mms-trace v0.3.5, go-mms v1.9.3 and go-iec61850 v1.20.2.

---

## v0.3.5

**Date:** 2026-11-14
**Previous release:** v0.3.4

No API change.

### Changed

- go-iec61850 v1.20.1 (was v1.19.4). v1.20.0 added the sender address of R-GOOSE and R-SV frames (`rsession.Transport.RecvFrom`); the library code of v1.20.1 is the same as v1.20.0.
- `mmstracectl` is built on go-mms-trace v0.3.4 (was v0.3.3), go-mms v1.9.2 and go-iec61850 v1.20.1.
- CI: otfabric/engineering policy 1.6 and the shared workflows v3.8.0. Releases now run the API compatibility gate before tagging.

---

## v0.3.4

**Date:** 2026-11-12
**Previous release:** v0.3.3

No API change.

### Changed

- go-mms v1.9.2 and go-iec61850 v1.19.4 (were v1.9.1 and v1.19.1). go-mms v1.9.2 makes the `iso.WithDialer` dialer follow the `net.Dialer` contract.
- `mmstracectl` is built on go-mms-trace v0.3.3, go-mms v1.9.2 and go-iec61850 v1.19.4.

---

## v0.3.3

**Date:** 2026-11-12
**Previous release:** v0.3.2

### Changed

- `mmstracectl` is built on go-mms-trace v0.3.2 (was v0.3.0).

---

## v0.3.2

**Date:** 2026-11-12
**Previous release:** v0.3.1

### Changed

- **Built on go-mms v1.9.1 and go-iec61850 v1.19.1** (were v1.9.0 and v1.19.0), in the library and in `mmstracectl`: range-checked integer conversions and Close-race fixes upstream. The decoding of captures is unchanged.
- CI: shared workflows otfabric/.github v3.6.0 (were v3.3.0 and v3.5.0), otfabric-policy v1.5.0 (was v1.4.2), and golangci-lint v2.15.0 instead of the shared default v2.1.6.

---

## v0.3.1

**Date:** 2026-11-11
**Previous release:** v0.3.0

### Changed

- `mmstracectl` is built on go-mms-trace v0.3.0 (was v0.2.0).

---

## v0.3.0

**Date:** 2026-11-11
**Previous release:** v0.2.1

### Changed

- **Built on go-mms v1.9.0 and go-iec61850 v1.19.0** (were v1.8.0 and v1.17.1), in the library and in `mmstracectl`. The decoding of captures is unchanged. go-mms v1.9.0 enforces the negotiated outstanding-request and nesting limits in its client; go-iec61850 v1.18.0 adds R-GOOSE/R-SV, setting group value banks, BufTm, control checks and an injectable clock, and changes report timing (see their release notes).

---

## v0.2.1

**Date:** 2026-11-11
**Previous release:** v0.2.0

### Changed

- `mmstracectl` is built on go-mms-trace v0.2.0 (was v0.1.3), so the CLI carries the go-mms v1.8.0 decoding of v0.2.0.

---

## v0.2.0

**Date:** 2026-11-11
**Previous release:** v0.1.4

### Changed

- **Built on go-mms v1.8.0 and go-iec61850 v1.17.1** (were v1.7.2 and v1.16.2), in the library and in `mmstracectl`. These are the ISO 9506 and IEC 61850 spec-review releases. What changes in an analysis:
- The confirmed-service CHOICE must be context-specific. A response whose service element is a universal SEQUENCE, such as the Write response `a1 05 02 01 00 30 00` in the public iti captures, is now reported with a decode error; it was decoded before. `testdata/captures/public/expected.json` records one more decode error each for `iti/iec` and `iti/MMS_Specific_Commands/iec61850_write.pcap`.
- Receive accepts BER as X.690 allows (non-minimal lengths and INTEGERs, indefinite length), and ServiceError and Reject PDUs are decoded in full.
- Captures of a go-mms v1.8.0 client end in `release` (Conclude, then A-RELEASE) rather than `conclude`, and a go-mms server answers an unsupported service with a Reject (`reject` status) rather than a ConfirmedError.

---

## v0.1.4

**Date:** 2026-11-10
**Previous release:** v0.1.3

### Changed

- Built on go-iec61850 v1.16.2 (was v1.15.2), for `goose.Decode` and `sv.Decode`. v1.15.2 to v1.16.2 do not change those decoders.
- `mmstracectl` is built on go-mms-trace v0.1.3 (was v0.1.1) and go-iec61850 v1.16.2, so it carries the go-mms v1.7.2 TimeOfDay decoding of v0.1.3.

---

## v0.1.3

**Date:** 2026-11-10
**Previous release:** v0.1.2

### Changed

- **Built on go-mms v1.7.2** (was v1.7.1), in the library and in `mmstracectl`. A TimeOfDay (BinaryTime) whose millisecond field is one day or more now decodes instead of failing the whole PDU: ISO 9506-2:2003 §7.5.1 only requires bits 28–31 to be zero, so a 4-octet value keeps the field as is (up to 2^28−1 ms, a deadline past midnight) and a 6-octet value carries it into the following days. A field with bits 28–31 set is rejected (otfabric/go-mms#30). In a capture, such a PDU is now decoded instead of being reported with a decode error.

---

## v0.1.2

**Date:** 2026-11-10
**Previous release:** v0.1.1

### Fixed

- **`mmstracectl` is built on library v0.1.1.** The v0.1.1 binaries still required library v0.1.0, so a read error after the file header and a gzip capture whose checksum does not match ended the read silently (exit 0). Now the command prints what was read and exits 3. The library is unchanged from v0.1.1.

### Tests

- `TestGzipChecksum` (`cmd/mmstracectl`) runs the command on a gzip capture with a broken checksum, so a pin of an older library fails the tests.

---

## v0.1.1

**Date:** 2026-11-10
**Previous release:** v0.1.0

### Fixed

- **A read error of the input is reported.** A read error after the file header, and a gzip capture whose checksum or length does not match, ended the read like a cut-short file (`File.TruncatedTail`, no error). They now return the result so far with an error wrapping `ErrCorrupt`. The `mmstracectl` binaries of v0.1.1 were built on library v0.1.0 and do not have this fix; v0.1.2 does.
- **An invalid gzip header wraps `ErrFormat`.** It returned the `compress/gzip` error, which wrapped neither sentinel (`mmstracectl` already exited 3).

### Documentation

- Every document checked against the code, the tests and the CLI: corrected claims (the SHA-256 covers the compressed bytes of a gzip capture; an association closes on a FIN in both directions; the CLI examples), the Wireshark comparison and the public captures scoped to what they show, and new [INTEROPERABILITY.md](INTEROPERABILITY.md), [OBSERVABILITY.md](OBSERVABILITY.md) and [docs/FEATURE-STATUS.md](docs/FEATURE-STATUS.md).

---

## v0.1.0

**Date:** 2026-11-09
**Previous release:** none

### Added

- `trace.Analyze` reads a pcap or pcapng capture (plain or gzip) and returns the MMS associations over ISO-on-TCP (open, close, AARE result, authentication mechanism, TSAPs, negotiated Initiate), their confirmed services paired by invoke ID with a status (`ok`, `error`, `reject`, `unanswered`, `orphan`, `pending`) and the latency, the InformationReports, and the GOOSE and Sampled Values streams with their sequencing issues. MMS is decoded by go-mms v1.7.1, COTP by go-cotp v1.3.0, GOOSE and SV by go-iec61850 v1.15.2.
- `trace.ErrCorrupt` (damage ended the read; the result so far is returned) and `trace.ErrFormat` (not a capture).
- `mmstracectl` with `info`, `associations`, `transactions` (alias `timeline`, filters `--service`, `--status`, `--assoc`), `reports`, `goose`, `sv` and `version`; `--format text|json|csv`, `--port`, `--max-packet`; `MMSTRACECTL_*` environment variables; shell completion; exit codes 0, 2, 3, 10 and 130.
- 12 captures recorded between independent IEC 61850 stacks of otfabric/iec61850-interop (`testdata/captures/interop`, `scripts/record-interop.sh`): MMS, IEC 61850 client, reporter and controller sequences, GOOSE and Sampled Values; every frame decodes and every request is paired.
- 75 public captures (ADSC Zeek MMS traces, ITI ICS-Security-Tools, QUT-ZSS-2023-MMS, ICS-Pcaps with sessions whose MMS names show ABB and Siemens IED models), with manifest, notices and checksums, held to their summaries by `TestPublicCaptures`.
- `make compare-wireshark`: the MMS PDUs of the interop and public captures are compared with Wireshark's dissector by kind, invoke ID and request service (PDUs of associations captured midstream are not compared); all captures match.
- Counters `BareMMS` (MMS straight in COTP, decoded as Wireshark does) and `TSOSegments` (IPv4 total length 0 from segmentation offload, taken at the captured length); `Transaction.ServerRequest` (a request the server sent, as in ObtainFile).
- Fuzz targets `FuzzAnalyze`, `FuzzPcapReader`, `FuzzPcapngReader` and `FuzzLinkIPTCP`.

### Known limitations

- MMS over TLS is not decodable; only TCP port 102 is searched by default.
- Captures of real devices come from public sources only: MMS sessions whose names show ABB and Siemens IED models and a capture named `iedscout.pcap` (ICS-Pcaps), traces from the EPIC testbed (ADSC) and community captures (ITI). Their device firmware and capture dates are not documented. They and the captures between independent stacks (libiec61850, iec61850bean, dscsystems, iec61850-rust, cB-Sigma) match Wireshark's dissector on the compared fields, except that PDUs of associations captured midstream (all of `iedscout.pcap`) are not compared; captures of current devices with documented firmware are still to be added ([LIMITATIONS.md](LIMITATIONS.md), [INTEROPERABILITY.md](INTEROPERABILITY.md)).

---
