# Pre-Authentication Stack Buffer Over-Write in `authenticationcgi_main` (GET Path Uses Unbounded `strcpy`)

> **Status:** CVE: Not assigned (identifier requested). Vendor notified 2026-10-17. Repository published for coordinated disclosure.


## Summary

A pre-authentication stack buffer over-write vulnerability was discovered in
TRENDnet TEW-752DRU v1 firmware v1.03B01. In `/htdocs/cgibin` →
`authenticationcgi_main`, the `GET` code path copies the `id` and `password` query
parameters into two 128-byte stack buffers using unbounded `strcpy()`. The `POST`
path for the same two buffers correctly uses `strncpy(..., 0x7f)`. No authentication
is required.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-752DRU (v1)
- Firmware: 1.03B01 (latest publicly available for this model; EOL since 2011)
  - Also affected: TEW-751DR v1.03B03, TEW733GR v1.03B01
- Firmware image signature: `wrgnd23_trendnet_tew752dru`
- SHA-256 of the tested image:
  `facbd373af3568a064e34f1a1b74f2840bd7fd5b6f3e54fe7fdcc66f7779c41a`

## Vulnerability Details

- Type: Stack-based Buffer Overflow / Out-of-bounds Write (CWE-121 / CWE-787)
- Component: `/htdocs/cgibin` → `authenticationcgi_main` at **0x0040b80c**
- Entry points: `GET /authentication.cgi` and `GET /webfa_authentication.cgi`
  (both names dispatch to this same function; `cgibin` is a multi-call binary that
  selects the handler by `basename(argv[0])`, and the sub-behaviour is selected
  inside the function by `sub_40AA40(argv[0])`)

### The defect: same buffers, `POST` bounded, `GET` unbounded

```asm
0x0040bcc0  lw    $t9, -0x7fd8($gp)   ; strcpy
0x0040bcc4  ...
0x0040bcc8  jalr  $t9
0x0040bccc  move  $a1, $v0            ; => strcpy($sp+0x590 /* user[128] */, <query "id">)

0x0040bd24  lw    $t9, -0x7fd8($gp)   ; strcpy
0x0040bd2c  jalr  $t9
0x0040bd30  addiu $a0, $sp, 0x610     ; => strcpy($sp+0x610 /* pass[128] */, <query "password">)
```

The mirrored `POST` path uses bounded copies on the same two buffers
(`cgibin_parse_request` callback `sub_40B020` at 0x0040b020):

```asm
0x0040b0b4  sb    $zero, 0x7f($s1)    ; user[0x7f] = '\0'
0x0040b114  sb    $zero, 0xff($s1)    ; pass[0xff] = '\0'
```

i.e. `strncpy(dst, val, 0x7f); dst[0x7f] = 0;` and
`strncpy(dst+0x80, val, 0x7f); dst[0xff] = 0;`.

**The bounded writer is the proof of the capacity**: the same two buffers are treated
as 128 bytes on one path and as unbounded on the other.

### Frame layout (three mutually corroborating bounds)

```
0x0590  char user[0x80]   128 B   <- strcpy #1 @0x40bcc0
0x0610  char pass[0x80]   128 B   <- strcpy #2 @0x40bd24
0x0690  char ip  [0x84]   132 B
0x0714  end of the 388-byte record
```

| Boundary | Establishing instruction |
|---|---|
| last byte of `user` = 0x60F | `0x0040b0b4 sb $zero,0x7f($s1)` with `$s1 = $sp+0x590` |
| last byte of `pass` = 0x68F | `0x0040b114 sb $zero,0xff($s1)` |
| `ip` begins at 0x690 | `0x0040acb8 addiu $a0,$v1,0x100` with `$v1 = $sp+0x590` |
| record ends at 0x714 | `0x0040bc20 addiu $a2,$zero,0x184` (`memset($sp+0x590,0,0x184)`) |

The function's frame is 0x12b8 (`0x0040b810 addiu $sp,$sp,-0x12b8`) and the saved
return address is at `0x12b4($sp)`.

### Source of the copied data is the raw query string

`fn_4131fc` is `sobj_get_string` (`0x00413204 lw $v0,0x14($a0)`), fed by
`sobj_add_string` which grows its buffer in 0x20-byte steps with `realloc` and has no
length cap. The data flow from the request is:

```
parse_uri              @0x403a64
  -> getenv("REQUEST_URI")  @0x403adc
  -> query-string parser    @0x4036b4
  -> callback               @0x40c2d8   (strcmp(name,"password") @0x40c310)
  -> sobj_add_string
  -> strcpy                 @0x40bcc0 / 0x40bd24
```

Only percent-decoding is applied. There is no length limit and no character filter.

### Authentication

None. A full scan of the function body for `sess_validate`, `sess_ispoweruser`,
`sess_get_uid` and `authentication` finds no call site inside
`0x0040b80c`–`0x0040c2d8`.

## Proof of Concept (non-destructive)

```http
GET /authentication.cgi?id=AAAA...(200 bytes)&password=BBBB...(200 bytes) HTTP/1.1
Host: <router>
```

Reaching the two `strcpy` calls requires:
`POST` is not needed, but `id` and `password` must both be non-empty, and the session
lookup must not have returned early — the response
`{"RESULT": "FAIL", "REASON": "ERR_TIMEOUT_OR_BADUID"}` confirms the request reached
the session logic, i.e. it is past both `strcpy` calls.

### Observed result (firmware rehost, real MIPS `httpd`)

| Test | Payload | HTTP | `httpd` alive |
|---|---|---|---|
| 1 | `GET`, id=200 B, password=200 B | 200 | yes |
| 2 | `GET`, id=`aaa`, password=**740 B** (near the 799-byte head limit) | 200 | yes |
| 3 | `POST`, id=200 B, password=740 B (control — bounded path) | 200 | yes |
| 4 | `GET`, password=1100 B (exceeds the request-head limit) | 500 | yes (rejected by `httpd`, not by the overflow) |

**The over-write executes but produced no observable failure at any deliverable
size.** Test 4's 500 is `httpd` refusing an over-long request head, not a crash.

### Why the return address is not reachable

`httpd` reads the request head into a fixed buffer of **799 bytes**:

```
read(fd, conn+0xa80, 0x31F)     ; jalr @0x40b1a8, addiu $a2,$zero,0x31f @0x40b1ac
```

Its `414 Request-URI Too Long` check applies only to the **path** (the `?` is NUL'd
at `0x40d0b0` before the length test at `0x40d860`), so the query string is bounded
only by the 799-byte head budget — about 750 usable bytes. The saved return address
is 3236 bytes from `$sp+0x610`. **Control-flow hijack is therefore not achievable on
this firmware**, and this report does not claim it.

The over-write is nonetheless real and reachable: any payload longer than 128 bytes
corrupts the adjacent `ip` field and the subsequent locals, and attacker data flows
into the device's session/account record (`strncpy($sp+0x1bc,$sp+0x690,0x40)` at
`0x0040c16c` and `lw $v0,0x710($sp); sw $v0,0x1b8($sp)` at `0x0040c1cc`/`0x0040c1e4`).

## Impact

A pre-authentication attacker can write attacker-controlled data past the bounds of
two 128-byte stack buffers. On this firmware the resulting over-write lands in the
function's own locals and flows into the session/account record; the saved return
address cannot be reached within the deliverable request size, so no control-flow
hijack was demonstrated and none is claimed.

Confirmed consequences: memory corruption of stack locals, and pollution of the
device's session/account record with attacker-controlled bytes. No crash was observed
in the tested configuration, so no denial-of-service impact is claimed either.

## CVSS 3.1

```
CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N  (4.3)
```

Deliberately conservative and scored strictly on observed effects: unauthenticated
and reachable, integrity impact from the out-of-bounds write and record pollution,
no demonstrated confidentiality or availability impact.

## Discovery

Discovered by Zimo-666 on 2026-10-17 via static reverse engineering of
`/htdocs/cgibin` and dynamic probing in a firmware rehost.

Vendor notified: 2026-10-17 (security@trendnet.com, support@trendnet.com).

## Honest limitations

- Not verified on physical hardware.
- No crash observed, so no DoS claim.
- The `POST` control path returns the same response body as the `GET` path, so this
  test cannot be used to prove the bounded/unbounded asymmetry behaviourally; that
  asymmetry rests on the static evidence (`strncpy(...,0x7f)` vs `strcpy`).
- `webfa_authentication.cgi` reaches the same function and the same buffers with the
  same absence of validation. It is the same root cause and is not counted separately.

---

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/REHOST_dynamic_test.txt` | Dynamic test matrix: 200 B and 740 B GET payloads return HTTP 200, no crash; POST control; size-over-limit case |

The evidence file is the original test record from the rehost run (2026-10-17).
