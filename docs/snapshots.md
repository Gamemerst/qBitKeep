# Encrypted snapshot compatibility

This is a recovery reference for qBitKeep developers. For a normal restore, follow [Recover a snapshot on another PC](backups.md#recover-a-snapshot-on-another-pc). The format is experimental. Keep your passphrase and a separate copy of important data.

## QBK14002

Each file contains the following fields in order. Lengths are in bytes.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | ASCII `QBK14002` |
| 8 | 1 | Passphrase encoding. 1 means UTF-16LE inherited from a migrated key. 2 means strict UTF-8 for a new key. |
| 9 | 16 | Random plan salt |
| 25 | 32 | Independent random archive nonce |
| 57 | 16 | Independent random AES IV |
| 73 | Variable | AES-256-CBC ciphertext with PKCS#7 padding |
| End minus 32 | 32 | HMAC-SHA256 over the exact header and ciphertext |

Do not normalize, trim, append a null byte or include a byte order mark when encoding the passphrase. PBKDF2-HMAC-SHA256 uses 600,000 iterations and the plan salt to produce 32 bytes. The Windows plan caches this master under a separate CurrentUser DPAPI layer. The passphrase is needed for portable recovery.

Use HKDF-SHA256 with the archive nonce as the extract salt and the master as input key material. Expand to 32 bytes separately for each ASCII info string, `QBK14002 encryption` and `QBK14002 authentication`. Each expansion has one block ending in the binary counter byte `01`. Verify the tag in constant time before decrypting or staging any content. Reject unknown magic, encoding, malformed lengths and trailing data.

## Legacy QBK14001

Read the eight ASCII bytes `QBK14001`, then the 16-byte plan salt and 16-byte IV. Ciphertext starts at offset 40. The final 32 bytes are the HMAC tag. Use the original UTF-16LE code units for PBKDF2 with the same iteration count, digest and output length. For each purpose compute HMAC-SHA256 keyed by the master over exactly `QBK14001 encryption` or `QBK14001 authentication` in ASCII. This format has no archive nonce or expansion counter. Read old archives in place. All new writes use QBK14002.

## Authenticated payload

All integers are signed little-endian. The first two 32-bit values are the selected groups and the number of entries. Group flags are settings 1, progress 2, feeds 4, plugins 8 and GeoIP 16. Each entry contains a 32-bit path length in bytes, that many strict UTF-8 bytes, a 64-bit content length and the exact uncompressed file bytes.

Paths use forward slashes and begin with `AppData/Roaming/qBittorrent/` or `AppData/Local/qBittorrent/`. Enforce the current allowlist, path safety, unique names and all size limits in `src/Versions.cs` and `src/Storage.cs`. Authentication does not make plugins safe. Treat each import as untrusted until the user has reviewed it. The timestamp in the filename cannot establish which copy is newest.

## Local key migration

The version 3 encrypted plan stores Base64 of a Windows CurrentUser DPAPI blob inside the protected plan. The inner plaintext is one encoding byte, the 16-byte salt and the 32-byte master. A version 2 plan is rewrapped on load and keeps encoding 1. The old string may remain in managed memory until collection during migration. The app clears temporary buffers where practical. Same-account processes, dumps and interrupted local staging remain risks.

`tests/Test-Versions.ps1` contains a fixed synthetic 1.4.1 archive with the test passphrase `test only sample phrase`. It also exercises current writes, a portable restore, changed tags, budget refusal and cleanup retries.
