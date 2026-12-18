# VulDB Submission Sheet — TRENDnet TEW-752DRU v1.03B01

Four entries. Submit **one at a time** (fill, click Add, start a new form).
Description is plain text — the form disables markup, so paste the block verbatim without the fence.

**Suggested order:** F8 → F16 → F6 → F14 (highest impact first; F14 last because its scored impact is smallest).

---

## Shared fields (identical for all four)

| Field | Value |
|---|---|
| Vendor | `TRENDnet` |
| Product | `TEW-752DRU` |
| Version or Commit | `1.03B01` |
| Request a CVE | ☑ checked |
| Vendor contacted beforehand | ☑ checked — vendor notified 2026-10-17 (security@trendnet.com, support@trendnet.com) |

---

## Entry 1 — TEW752DRU-F8

| Field | Value |
|---|---|
| Vulnerability Class | `File Name or Path External Control (CWE-73)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-752DRU-cves/tree/main/TEW752DRU-F8 |

**Description (paste as plain text):**

```
An arbitrary file write vulnerability was discovered in TRENDnet TEW-752DRU firmware v1.03B01 (also affecting TEW-751DR v1.03B03 and TEW733GR v1.03B01). When an uploaded SEAMA firmware container is parsed by /htdocs/cgibin, the metadata key 'dev' is used directly as the path for fopen(path, 'w+') at 0x004066bc, after the value is copied from the NUL-separated metadata block at 0x004065e8. The only path validation is a single strcmp against the literal string '/dev/mtdblock/2' at 0x00406674, so every other absolute path is accepted. The container integrity check is forgeable: cgibin_verify_seamafile compares the metadata key 'signature' with a plaintext strcasecmp at 0x00403074 against the constant in /etc/config/image_sign, which is 'wrgnd23_trendnet_tew752dru' and is embedded in every publicly distributed firmware image, while the MD5 covers only the attacker-supplied payload. The metadata key 'noheader=1' makes the payload be written verbatim. Reproduction: with a valid administrator session, POST a multipart/form-data body containing a two-record SEAMA container to /seama.cgi; the first record carries signature=wrgnd23_trendnet_tew752dru, the second carries dev=/var/tmp/PWNED and noheader=1. The file appears at the chosen absolute path with the chosen content. The same request without a session cookie creates no file, confirming the authentication gate. A notable consequence was identified: the firmware's own configuration-download flow, /etc/scripts/dlcfg_hlper.sh, reads /etc/config/devconf, whose content is '/dev/mtdblock/3', and passes it as seama -m dev=$devn at line 8, then copies the result to /htdocs/web/docs/config.bin at line 9. Since only '/dev/mtdblock/2' is filtered, uploading the vendor's own config.bin writes the configuration MTD partition, and writes to an MTD partition persist across reboots, unlike writes to the /var ramfs. Proposed CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.0). Discovered by Zimo-666 via firmware rehosting and static reverse engineering.
```

---

## Entry 2 — TEW752DRU-F16

| Field | Value |
|---|---|
| Vulnerability Class | `OS Command Injection (CWE-78)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-752DRU-cves/tree/main/TEW752DRU-F16 |

**Description (paste as plain text):**

```
An OS command injection vulnerability was discovered in TRENDnet TEW-752DRU firmware v1.03B01 (also affecting TEW-751DR v1.03B03 and TEW733GR v1.03B01). The WAN IPv4 address stored at /inet/<inf>/ipv4/ipaddr and the DS-Lite remote address stored at /inet/<inf>/ipv4/ipv4in6/remote are not format validated at any layer. The SETCFG layer, /htdocs/phplib/setcfg/libs/inet.php, performs set($t.'/ipaddr', query($f.'/ipaddr')) in nine places with no format check. The validation layer, /htdocs/phplib/fatlady/INET/inet.php at lines 203 to 206, only performs a subnet overlap comparison using ipv4networkid(); because that ePHP builtin returns an empty string for an invalid address, a comparison of '' against another interface's valid network id is false, so the FAILED branch is never taken and an invalid address passes validation. The dedicated validator INET_validv4addr() does exist in the same firmware, at /htdocs/phplib/inet.php line 23, and is called by fatlady/WIFI/wifi.php lines 208 and 232 and fatlady/BWC/bwc.php lines 58 and 79, but no call exists anywhere under fatlady/INET/ or setcfg/, so the WAN address field is the one place the available validator was not connected. The value is then emitted unquoted into a service start script that runs as root: /etc/services/IPV4.DSLITE.php line 39 startcmd('ip -6 tunnel add '.$devnam.' mode ip4ip6'.$rcmd.$lcmd) and line 43 startcmd('ip -4 addr add '.$b4addr.' dev '.$devnam), whose output is written into the START script by /etc/services/INET/inet_ipv4.php line 325. Reproduction: set the two configuration values to a string containing a semicolon and invoke the DSLite service action; the generated start script then contains the literal text 'ip -4 addr add 1.2.3.4;>PWNED_DSL; dev ip4ip6.WAN-1' and 'ip -6 tunnel add ip4ip6.WAN-1 mode ip4ip6 remote 2001:db8::1;>PWNED_RM;', so the injected redirections become independent commands when the script is executed as root. With benign values the same script contains no injection, and the only variable between the two runs is the configuration value. An authenticated attacker obtains arbitrary command execution as root. The same pattern of an unvalidated configuration value echoed into a root executed service script also exists in etc/services ACCESSCTRL.php lines 39 to 44, where the access control rule value reaches 'iptables -s', and in IPTPFWD.php line 156, where wakeonlan_mac reaches 'arp -s'; both were confirmed statically. Proposed CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.0). Discovered by Zimo-666 via configuration flow auditing, static reverse engineering and dynamic verification in a firmware rehost.
```

---

## Entry 3 — TEW752DRU-F6

| Field | Value |
|---|---|
| Vulnerability Class | `NULL Pointer Dereference (CWE-476)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-752DRU-cves/tree/main/TEW752DRU-F6 |

**Description (paste as plain text):**

```
A NULL pointer dereference vulnerability was discovered in TRENDnet TEW-752DRU firmware v1.03B01 (also affecting TEW-751DR v1.03B03 and TEW733GR v1.03B01). Five CGI handlers in /htdocs/cgibin, namely /fwup.cgi, /seama.cgi, /dlcfg.cgi, /dldongle.cgi and /dlapn.cgi, share a download code path that calls getenv('HTTP_REFERER') at 0x0040710c and passes the result directly to strdup at 0x0040712c with no NULL test in between, so a request that carries no Referer header dereferences address zero and the CGI process terminates. The variable is absent rather than empty because the web server builds the CGI environment only from the request headers it actually parsed: the HTTP_ loop at 0x00402aa4 is bounded by hc->hdr_count, whose only writer is 0x0040d73c in the request parser, so a header that was not sent produces no environment variable at all. Reproduction: send a multipart/form-data POST to any of the five endpoints with a file part and no Referer header; the request returns HTTP 500 with the body '<title>500 Internal Server Error</title>', while the identical request carrying a Referer header completes normally and returns HTTP 301. All five endpoints were verified with this differential, and the web server itself stays alive because the CGI child is spawned per request. Two control observations matter: using Content-Type application/octet-stream instead of multipart/form-data returns HTTP 200 with no crash at all five endpoints, because the handler rejects the content type before reaching the strdup, and a Referer header that is present but empty produces HTTP_REFERER= and does not crash, so only a fully absent header triggers the fault. Impact is limited to the failure of the individual request, since cgibin is spawned per request and the device continues serving other traffic; this is a robustness defect and not a service-disabling denial of service. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H (6.5). Discovered by Zimo-666 via static reverse engineering and dynamic differential verification in a firmware rehost.
```

---

## Entry 4 — TEW752DRU-F14

| Field | Value |
|---|---|
| Vulnerability Class | `Buffer Overflow - Out-of-bounds Write (CWE-787)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-752DRU-cves/tree/main/TEW752DRU-F14 |

**Description (paste as plain text):**

```
A stack buffer over-write vulnerability was discovered in TRENDnet TEW-752DRU firmware v1.03B01 (also affecting TEW-751DR v1.03B03 and TEW733GR v1.03B01). In /htdocs/cgibin, the function authenticationcgi_main at 0x0040b80c copies the 'id' and 'password' query parameters into two 128-byte stack buffers with unbounded strcpy at 0x0040bcc0 and 0x0040bd24, while the POST code path for the very same two buffers uses bounded copies strncpy(dst,val,0x7f) with dst[0x7f]=0 at 0x0040b0b4 and strncpy(dst+0x80,val,0x7f) with dst[0xff]=0 at 0x0040b114; that asymmetry proves the 128-byte capacity. The data source is the raw query string, four hops from the request: parse_uri at 0x00403a64, getenv('REQUEST_URI') at 0x00403adc, the query-string parser at 0x004036b4, the callback at 0x0040c2d8, and sobj_get_string, which has no length cap. The function contains no call to sess_validate, sess_ispoweruser, sess_get_uid or authentication, so no session is required; the GET request only needs both 'id' and 'password' to be non-empty. Reproduction: GET /authentication.cgi?id=<200 bytes>&password=<200 bytes>; the response {"RESULT":"FAIL","REASON":"ERR_TIMEOUT_OR_BADUID"} confirms the request reached the session logic, i.e. it is past both strcpy calls. The over-write executes but produced no observable failure at any deliverable size, including 740 bytes, which is near the 799-byte request-head limit of the web server (read(fd, conn+0xa80, 0x31f) at 0x0040b1ac); the saved return address is 3236 bytes away from the destination, so control-flow hijack is not achievable on this firmware and is explicitly not claimed. Confirmed consequences are memory corruption of adjacent stack locals, including the 132-byte 'ip' field at 0x690, and pollution of the device session and account record with attacker-controlled bytes through strncpy at 0x0040c16c and through 0x0040c1cc. webfa_authentication.cgi reaches the same function and the same buffers with the same absence of validation and is the same root cause. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N (4.3, conservative, scored on observed effects only). Discovered by Zimo-666 via static reverse engineering and dynamic probing in a firmware rehost.
```

---

## Notes

- All four descriptions end with `Discovered by Zimo-666 via ...` — keep that closing sentence.
- **TEW752DRU-F14** is scored on observed effects only (4.3, integrity impact) and states explicitly that
  RCE is not claimed. Do not raise the score in the form.
- **TEW752DRU-F6** is a per-request robustness defect (HTTP 500 on one request), not a persistent DoS.
- **TEW752DRU-F16**'s two additional vectors (ACCESSCTRL / IPTPFWD) are folded into the same advisory and
  are static-only; they are not separate entries.
- **TEW752DRU-F8**'s configuration-partition consequence is a static inference; the demonstrated part is
  the arbitrary file write to an absolute path.
