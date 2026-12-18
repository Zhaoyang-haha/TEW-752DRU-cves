# Authenticated OS Command Injection via Unvalidated WAN IPv4 / DS-Lite Configuration Values

> **Status:** CVE: Not assigned (identifier requested). Vendor notified 2026-10-17. Repository published for coordinated disclosure.


## Summary

An authenticated OS command injection vulnerability was discovered in TRENDnet
TEW-752DRU v1 firmware v1.03B01. The WAN IPv4 address and the DS-Lite remote address
are stored in the configuration database without any format validation and are then
interpolated unquoted into a shell script that the service subsystem executes as
`root`. An administrator — or anyone who obtains an admin session — can therefore
execute arbitrary commands as `root`.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-752DRU (v1)
- Firmware: 1.03B01 (latest publicly available for this model; EOL since 2011)
  - Also affected: TEW-751DR v1.03B03, TEW733GR v1.03B01
- Firmware image signature: `wrgnd23_trendnet_tew752dru`
- SHA-256 of the tested image:
  `facbd373af3568a064e34f1a1b74f2840bd7fd5b6f3e54fe7fdcc66f7779c41a`

## Vulnerability Details

- Type: OS Command Injection (CWE-78)
- Component: `etc/services/IPV4.DSLITE.php` (invoked from
  `etc/services/INET/inet_ipv4.php`), configuration paths
  `/inet/<inf>/ipv4/ipaddr` and `/inet/<inf>/ipv4/ipv4in6/remote`
- Root cause — three layers, all of which fail to validate or escape:

  **(a) The emitting code is an unescaped string concatenation.**

  ```php
  function startcmd($cmd) { if($_GLOBALS["ACTION"]=="DSLITE_START") echo $cmd."\n"; }

  16:  $b4addr = query($inetp."/ipv4/ipaddr");            // from the config DB
  19:  $remote = query($inetp."/ipv4/ipv4in6/remote");     // from the config DB
  38:      $rcmd = " remote ".$remote;
  39:      startcmd("ip -6 tunnel add ".$devnam." mode ip4ip6".$rcmd.$lcmd);
  43:          startcmd("ip -4 addr add ".$b4addr." dev ".$devnam);
  ```

  `startcmd()` merely echoes; its stdout becomes the content of the service's START
  script, which is written and executed as `root`:

  ```php
  etc/services/INET/inet_ipv4.php:325
      fwrite(a,$START, "phpsh /etc/scripts/IPV4.DSLITE.php ACTION=DSLITE_START INF=".$inf." ... &\n");
  ```

  **(b) The SETCFG layer copies the value verbatim.**

  `htdocs/phplib/setcfg/libs/inet.php` performs
  `set($t."/ipaddr", query($f."/ipaddr"));` in nine places (lines 15, 45, 63, 91,
  125, 171, 246, 286, 296). There is no `preg_match`, no `ereg`, and no format check
  anywhere in the file.

  **(c) The validator layer parses the value but never checks its format.**

  `htdocs/phplib/fatlady/INET/inet.php:203-206` contains the only reference to
  `ipaddr` in the whole validation path:

  ```php
  if (ipv4networkid(query($v_inetp."/ipv4/ipaddr"), $mask) ==
      ipv4networkid(query($inetp."/ipv4/ipaddr"), $mask))
  {
      return set_result("FAILED", $inetp."/ipaddr",
          i18n("The network id of $1 is the same with $2.", $inf, $v_inf));
  }
  ```

  This is a **subnet-overlap comparison**, not a format check. `ipv4networkid()` is
  an ePHP builtin that returns the empty string for an invalid address — a convention
  the firmware itself relies on elsewhere:

  ```php
  htdocs/phplib/fatlady/DHCPS/dhcps4.php:93
      if (ipv4networkid($router,32)=="" && $router!="")   // used to detect invalid input
  htdocs/phplib/inet.php:44   INET_validv4network()
      $ipid = ipv4networkid($ipaddr, $mask);
      if ($ipid == "") return 0;
  ```

  Therefore, substituting an attacker value:

  | Expression | Value |
  |---|---|
  | `ipv4networkid("1.2.3.4;>PWNED_DSL;", $mask)` | `""` (invalid input) |
  | `ipv4networkid(<other interface's valid ip>, $mask)` | a non-empty network id |
  | comparison `"" == "<non-empty>"` | **FALSE** |
  | ⇒ the `set_result("FAILED", ...)` branch | **not taken ⇒ validation passes** |

  **(d) The dedicated validator exists but is not wired to this path.**

  `htdocs/phplib/inet.php:23` defines `INET_validv4addr($ipaddr)`, and it *is* used
  elsewhere in the same firmware:

  | Call site | Purpose |
  |---|---|
  | `htdocs/phplib/fatlady/WIFI/wifi.php:208` | RADIUS server address |
  | `htdocs/phplib/fatlady/WIFI/wifi.php:232` | WAPI AS address |
  | `htdocs/phplib/fatlady/BWC/bwc.php:58` | captive-portal start IP |
  | `htdocs/phplib/fatlady/BWC/bwc.php:79` | captive-portal end IP |

  A repository-wide search finds **no** call under `fatlady/INET/` or `setcfg/`.
  The WAN/LAN IPv4 address field is the one place where the available validator was
  not connected.

- Authentication: required (an administrator changes the WAN configuration).

## Proof of Concept (non-destructive)

Values are written into the configuration database (simulating a configuration that
already passed the flawed validation), and the service script is then executed the
same way `inet_ipv4.php` does it:

```bash
xmldbc -s /inet/WAN-1/ipv4/ipaddr            '1.2.3.4;>PWNED_DSL;'
xmldbc -s /inet/WAN-1/ipv4/ipv4in6/remote    '2001:db8::1;>PWNED_RM;'
xmldbc -P /etc/scripts/IPV4.DSLITE.php \
    -V ACTION=DSLITE_START -V INF=WAN-1 -V IFNAME=eth0 \
    -V INET=IPV4 -V INETP=/inet/WAN-1 -V INFPREV=
```

### Observed result — generated START script (this is what `root` executes)

```sh
#!/bin/sh
# inet_start_ipv4_dslite(WAN-1,eth0,IPV4,/inet/WAN-1,)
echo $$ > /var/run/dslite_start.pid
ip -6 tunnel add ip4ip6.WAN-1 mode ip4ip6 remote 2001:db8::1;>PWNED_RM;
ip link set dev ip4ip6.WAN-1 up
ip -4 addr add 1.2.3.4;>PWNED_DSL; dev ip4ip6.WAN-1
ip route add default dev ip4ip6.WAN-1
event WAN-1.UP
echo 1 > /var/run/WAN-1.UP
exit 0
```

The `;` terminates the intended `ip` command; `>PWNED_RM;` and `>PWNED_DSL;` become
independent commands when the script runs as `root`.

### Control test — benign values produce no injection

```sh
#!/bin/sh
# inet_start_ipv4_dslite(WAN-1,eth0,IPV4,/inet/WAN-1,)
echo $$ > /var/run/dslite_start.pid
ip -6 tunnel add ip4ip6.WAN-1 mode ip4ip6 remote 2001:db8::1
ip link set dev ip4ip6.WAN-1 up
ip -4 addr add 1.2.3.4 dev ip4ip6.WAN-1
ip route add default dev ip4ip6.WAN-1
event WAN-1.UP
echo 1 > /var/run/WAN-1.UP
exit 0
```

The only variable between the two runs is the configuration value.

## Impact

An authenticated attacker obtains arbitrary command execution as `root` on the
router. Persistence is available via the usual configuration and service mechanisms.

The same "unvalidated configuration value echoed into a root-executed service script"
pattern occurs in at least two further services in the same firmware; those were
confirmed statically but not reproduced dynamically:

| Service | Field | Emitted command | Missing validation |
|---|---|---|---|
| `etc/services/ACCESSCTRL.php:39-44` | access-control rule `value` (source IP or MAC) | `iptables -t filter -A FOR_POLICY_RULE<n> -s <value> …` | fatlady validates rule count and URLs but not `value`; `setcfg/ACCESSCTRL.php:23` moves the whole subtree with `movc()` |
| `etc/services/IPTPFWD.php:156` | `wakeonlan_mac` of a virtual-server entry described `Wake-On-Lan` | `arp -s <ipaddr> <wakeonlan_mac>` | `setcfg/libs/pfwd.php:58` copies the value directly; fatlady performs no format check |

These are reported as additional vectors of the same weakness class, in the same
product and firmware, not as separate findings.

## CVSS 3.1

```
CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H  (8.0)
```

`PR:L` because an administrator session is required. `AV:A` because the management
interface is LAN-facing in the default configuration.

## Discovery

Discovered by Zimo-666 on 2026-10-17 via configuration-flow auditing plus static
reverse engineering, and confirmed dynamically in a firmware rehost.

Vendor notified: 2026-10-17 (security@trendnet.com, support@trendnet.com).

## Notes on prior art

The generic class — an administrator-supplied IP address field that is not validated
and is later interpolated into a shell command — is well represented in CVE
literature (e.g. CVE-2024-39762 / CVE-2024-39763 / CVE-2024-39764 for Wavlink
`set_add_routing()` `netmask`/`gateway`/`dest`; CVE-2025-29228 for Linksys E5600
`mc.ip`; CVE-2018-10431 for D-Link traceroute host). No DS-Lite configuration
command injection CVE was found for any router vendor.

A public draft for TRENDnet TEW-823DRU lists `wan_dslite_aftr` (the DS-Lite AFTR
address) among NVRAM keys that reach `_system()`/`popen()` via `bin/cli`. That is a
different model and a different layer (NVRAM/CLI rather than an ePHP-generated
service script); it is cited here for completeness.

---

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/REHOST_injection_confirmed.txt` | The injected values appear verbatim in the root-executed DSLite START script; benign-value control shows no injection |

The evidence file is the original test record from the rehost run (2026-10-17).
