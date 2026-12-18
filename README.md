# TEW-752DRU-cves — Security Advisories

Security vulnerabilities discovered in the **TRENDnet TEW-752DRU** (v1) wireless router, firmware
**1.03B01** — the latest publicly available firmware for this model (the product is end-of-life,
EOL since 2011).

The same `cgibin` / `httpd` / `xmldbc` binaries and the same service scripts are shared by the
**TEW-751DR v1.03B03** and **TEW733GR v1.03B01** builds from the same vendor firmware line, so the
findings below should be assumed to affect those models as well unless stated otherwise.

> **Status:** CVE: Not assigned (identifiers requested). Vendor notified 2026-10-17.
> Repository published for coordinated disclosure.

## Affected product

| | |
|---|---|
| Vendor | TRENDnet |
| Product | TEW-752DRU (v1) |
| Firmware | 1.03B01 (latest publicly available for this model; EOL) |
| Also affected | TEW-751DR v1.03B03, TEW733GR v1.03B01 (same firmware line) |
| Firmware image signature | `wrgnd23_trendnet_tew752dru` |
| Tested image SHA-256 | `facbd373af3568a064e34f1a1b74f2840bd7fd5b6f3e54fe7fdcc66f7779c41a` |
| Platform | MIPS32 little-endian, uClibc 0.9.30.1, BusyBox 1.14.1 |

## Advisory index

| ID | Advisory | Auth | CWE | CVSS 3.1 |
|---|---|---|---|---|
| [TEW752DRU-F8](TEW752DRU-F8/) | Authenticated arbitrary file write via SEAMA metadata `dev` key (leads to configuration partition overwrite) | admin | `CWE-73` | 8.0 |
| [TEW752DRU-F16](TEW752DRU-F16/) | Authenticated OS command injection via unvalidated WAN IPv4 / DS-Lite configuration values | admin | `CWE-78` | 8.0 |
| [TEW752DRU-F14](TEW752DRU-F14/) | Pre-authentication stack buffer over-write in `authenticationcgi_main` (GET path uses unbounded `strcpy`) | **none** | `CWE-787` | 4.3 |
| [TEW752DRU-F6](TEW752DRU-F6/) | Pre-authentication NULL pointer dereference in five download/firmware CGI handlers | **none** | `CWE-476` | 6.5 |

## Summary of each advisory

- **TEW752DRU-F8** — When an uploaded SEAMA firmware container is parsed, the metadata key `dev` is used
  directly as the path for `fopen(path, "w+")`; the only filter rejects `/dev/mtdblock/2`, so every
  other absolute path is accepted. The container signature check is a plaintext `strcasecmp` against a
  constant embedded in every public firmware image, and `noheader=1` writes the payload verbatim.
  With an administrator session, the attacker writes a file of their choosing to an absolute path of
  their choosing — including the configuration MTD partition, which persists across reboots.
- **TEW752DRU-F16** — The WAN IPv4 address and the DS-Lite remote address are not format validated at
  any layer: the validator that exists in the firmware (`INET_validv4addr`) is called from WIFI and BWC
  but not from `fatlady/INET/` or `setcfg/`. The value is emitted unquoted into a service start script
  that runs as root (`ip -4 addr add <value> dev ...`), so a semicolon in the configuration value
  becomes an independent command.
- **TEW752DRU-F14** — `authenticationcgi_main` copies the `id` and `password` query parameters with
  unbounded `strcpy()` into two 128-byte stack buffers, while the POST path for the same two buffers
  uses bounded `strncpy(..., 0x7f)`. The overwrite executes but no control-flow hijack is achievable
  within the request-size limit (saved `$ra` is 3236 bytes away), and no crash was observed; the
  advisory explicitly does not claim RCE or DoS.
- **TEW752DRU-F6** — Five download/firmware CGI handlers (`/fwup.cgi`, `/seama.cgi`, `/dlcfg.cgi`,
  `/dldongle.cgi`, `/dlapn.cgi`) call `strdup(getenv("HTTP_REFERER"))` with no NULL test. A request
  without a `Referer` header returns HTTP 500 for all five (differential 5/5), while the same request
  with the header returns HTTP 301. Impact is limited to the individual request.

## Method

All findings were obtained by static reverse engineering of the extracted firmware
(`/htdocs/cgibin`, `/sbin/httpd`, `/usr/sbin/xmldbc`, `/usr/sbin/servd`, and the PHP/shell service
scripts) combined with dynamic verification in a full-system rehost: the firmware rootfs extracted
from the vendor image, `chroot` into that rootfs on a Linux host with `binfmt_misc` registered for
`qemu-mipsel` so the real MIPS `httpd` spawns the real MIPS `cgibin` as a child, the `xmldb`
configuration daemon, and a session record in the device's own 232-byte format so `sess_ispoweruser`
behaves as on hardware.

No physical device was harmed. All proof-of-concept material is non-destructive: the payloads only
create marker files with fixed content inside the rehosted filesystem.

## Scoring philosophy

Scores follow observed effects, not suspected ones. Where an over-write was proven to execute but no
control-flow hijack was achievable within the deliverable request size (F14), the score reflects
integrity impact only and the advisory states explicitly that RCE is not claimed.

## Honest limitations

- **No physical-device verification** — all testing was in a rehosted environment.
- **F8's MTD-partition consequence is a static inference** — the rehost has no real `/dev/mtdblock/*`
  nodes, so the write to the configuration partition itself was not exercised.
- **F16's two additional vectors** (ACCESSCTRL / IPTPFWD) are static-only and are folded into the same
  advisory rather than counted separately.
- **F14:** no crash observed at any deliverable size; RCE not claimed.
- **F6:** per-request impact only; this is a robustness defect, not a persistent DoS.

## Disclosure timeline

- 2026-10-17 — findings documented, dynamic verification completed
- 2026-10-17 — vendor notified (security@trendnet.com, support@trendnet.com)
- CVE identifiers requested via VulDB — pending

## Researcher

**Zimo-666** — independent security researcher.

All testing was performed in an isolated, authorized environment. The proof-of-concept code is
intended for authorized testing against devices you own or are explicitly permitted to test.
