# Zeek btest SMB traces (upstream test data)

These two SMB pcaps are unmodified upstream Zeek btest traces. They are test
data (not customer or production traffic) and are committed so `engine-ci` can
verify SMB1/SMB2 field coverage deterministically instead of hand-building SMB
frames that the stock analyzers do not reliably accept.

| File | Upstream path (v9.0.1) | Size (bytes) | sha256 |
| --- | --- | --- | --- |
| `raw_ntlm_in_smb.pcap` | `testing/btest/Traces/smb/raw_ntlm_in_smb.pcap` | 27214 | `60186246ae31a9a076024cf718d6106c7487144dba8f891c144012592c2ef01f` |
| `smb2_100_small_files.pcap` | `testing/btest/Traces/smb/smb2_100_small_files.pcap` | 238734 | `af5928da2ec416066b303cec414d38d6bfeddb75214c0eb44b11836ff98f7ac6` |

## Source

- Downloaded from the Zeek `v9.0.1` tag:
  - `https://raw.githubusercontent.com/zeek/zeek/v9.0.1/testing/btest/Traces/smb/raw_ntlm_in_smb.pcap`
  - `https://raw.githubusercontent.com/zeek/zeek/v9.0.1/testing/btest/Traces/smb/smb2_100_small_files.pcap`
- Upstream project: Zeek, <https://github.com/zeek/zeek>
- Upstream version: `v9.0.1` (the same version as the engine image).

## License

BSD-3-Clause. See the Zeek `COPYING` file at
<https://github.com/zeek/zeek/blob/v9.0.1/COPYING>. These pcaps are part of the
Zeek source tree's btest fixtures and are redistributed here unmodified as test
data; the Zeek license and copyright notices continue to apply.

## Contents and privacy

- `raw_ntlm_in_smb.pcap`: SMB1 NEGOTIATE / SESSION_SETUP / TREE_CONNECT /
  TRANS2 / NT_CREATE, with NTLMSSP Type1/2/3. Test values include user `test`,
  host `TEST-F7DFBC3FE9` and server address `192.168.56.101`.
- `smb2_100_small_files.pcap`: SMB2/3 NEGOTIATE / SESSION_SETUP / TREE_CONNECT /
  / CREATE / WRITE / READ / CLOSE, with NTLMSSP Type1/2/3. Test values include
  user `zeek` and two trees on `127.0.0.1`: `\\127.0.0.1\IPC$` (PIPE) and
  `\\127.0.0.1\public` (DISK).

All usernames, domains, hostnames and addresses are upstream test values. No
customer data is present.

## Integrity

`engine-ci` runs Zeek over the committed bytes; the expected field values in
`tests/check_protocol_gaps.py` (SMB1/SMB2 modes) match these traces. The traces
carry NIC-offload checksums, so `ci.sh` runs Zeek with `-C` (checksum validation
off only, as the upstream btest harness does); packet contents are still parsed
normally. Do not edit or regenerate these files. If a different upstream tag is
required, re-download the files, update this sha256 table and the checker
expectations in one PR.
