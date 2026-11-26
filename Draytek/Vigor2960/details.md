# Draytek Vigor2960 — Predictable Administrator Session Identifier (Unauthenticated Session Forgery from Device Uptime)

## Summary

The web management interface of the Draytek Vigor2960 router builds the administrator session cookie `SESSION_ID_VIGOR` as a **keyless MD5 hash of five values, four of which are public**:

```
SESSION_ID_VIGOR = "<level>:" + UPPERHEX( MD5(
        user + ":password@" + client_ip + <uptime_at_login> + ":" + level ) )
```

`:password@` is a **literal string**, not the administrator's password, so the token contains no secret at all. No CSPRNG, no server-side salt, no per-session random value and no HMAC is involved. The only input an outsider cannot read directly is `<uptime_at_login>` — `/proc/uptime` at the instant the administrator logged in. That value is a small, monotonically increasing integer which the device itself exposes without authentication in several ways, and which the attacker can otherwise bound (a reboot or a login is observable from outside).

The token is validated by a plain lookup in `/var/session.json` (`status -2` = found, `-1` = not found, `-10` = no cookie), with **no source-address check**. Consequently an unauthenticated attacker who can bound the login uptime to a few hundred seconds can reconstruct a live administrator cookie offline, then use it from any host to read the full device configuration and to create an additional administrator account.

The derivation was verified byte-for-byte against cookies **issued by the device itself**, both on physical hardware and under QEMU emulation of firmware 1.5.1.9, and the full chain (guess cookie → authenticated request → create a level-7 administrator) was executed end to end.

## Affected Product

| Field | Value |
|-------|-------|
| Vendor | Draytek |
| Device | Vigor2960 |
| Firmware | 1.5.1.9 |
| Architecture | ARM 32-bit, Linux, BusyBox 1.4.2, lighttpd (`Server: DWS`) |
| Components | `www/cgi-bin/mainfunction.cgi` (token generation and validation), `/var/session.json` (session table), `etc/lighttpd/lighttpd.conf` |
| Possibly affected | Other Vigor models sharing `mainfunction.cgi` (Vigor3900 and the 2960 run the same web platform code) |

## Vulnerability

### 1. The token is a keyless MD5 over predictable inputs

The generation routine is visible in `www/cgi-bin/mainfunction.cgi`, where the following strings sit next to each other in the string table:

```
%s:%s:%s                     (offset 423)   user : literal : client_ip
:password@                   (offset 424)   <- literal, NOT the real password
%d:%s                        (offset 425)   decimal uptime : level
Set-Cookie: %s=%d:%s;path=/  (offset 426)
SESSION_ID_VIGOR             (offset 315)
/var/session.json            (offset 354)
```

which yields exactly

```
token = MD5( user + ":password@" + client_ip + DECIMAL(uptime_at_login) + ":" + level )
cookie = DECIMAL(level) + ":" + UPPERHEX(token)
```

Example, taken from a real device-issued cookie (`7:3EA05239831B01729D046AA2B473AA0A`, login over the WAN side at uptime 82):

```
MD5("admin:password@10.99.0.282:7") = 3EA05239831B01729D046AA2B473AA0A
```

Properties that make this exploitable:

* **No secret.** Not an HMAC; there is no server-side key. Anyone who can reproduce the input string reproduces the cookie.
* **No randomness.** Two logins with the same `(user, ip, uptime, level)` produce the same cookie; there is no nonce, no counter, no rotation.
* **No password.** `":password@"` is a literal. The design apparently intended to bind the token to the password; it does not. 
* Therefore the effective entropy of an administrator credential is the entropy of a seconds-resolution uptime value — a few bits to ~20 bits — against a requirement of ≥128 bits of unpredictability for a session identifier.

### 2. The only unknown input is the uptime at login time, and it is bounded

`starttime` is not `lasttime` and not the current uptime: it is `/proc/uptime` at the moment the session row was created. That has two useful properties for an attacker:

* it is **bounded above** by the current uptime, which is monotonic and observable;
* it is **clustered** whenever the attacker knows roughly when the administrator logged in, or when the device rebooted.

Oracles that were confirmed to work without any credentials:

| Oracle | What it yields | Where |
|--------|----------------|-------|
| `GET /status_system_interface` on the portal socket (tcp/59887) | `{"system": {"uptime": "<s>"}}`, refreshed every ~30 s from `/proc/uptime` | LAN side (the portal shares `/var` as its document root) |
| `Date:` header | `epoch - 1293840000` = uptime, while the clock is still at the firmware's 2011-01-01 boot base | any side |
| Observed reboot / observed login | interval containing `starttime` | any side |

When none of these applies, the attacker still wins with a coarse bound, because the search is linear and the validation endpoint has no rate limit (see §4).

### 3. Validation is a table lookup with no source-address binding

Every authenticated CGI call carries the cookie; the device looks the cookie up in `/var/session.json`:

```json
{"7:3EA05239831B01729D046AA2B473AA0A":
   {"username": "admin", "ip": "10.99.0.2", "lasttime": 82,
    "starttime": 82, "level": 7, "updatetime": 300}}
```

Responses observed for `action=jsonstatus`:

| Cookie sent | `status` | Meaning |
|---|---|---|
| a cookie present in the table | `-2` | accepted |
| a syntactically valid but unknown cookie | `-1` | rejected |
| no cookie at all | `-10` | rejected |

The `ip` field is **recorded but never compared** against the requester, so a cookie derived with the administrator's address works from any address — the derivation needs the victim's IP, the validation does not.

### 4. Guessing is cheap, unthrottled and self-sustaining

* One candidate costs one small POST to `/cgi-bin/mainfunction.cgi`. In emulation (QEMU emulating ARM, i.e. a lower bound) 17–28 requests/second were sustained; commodity hardware is faster.
* There is **no rate limit and no lockout** on this lookup. (`acc_ctrl.fail_times` only counts failed *logins* from one address.)
* Each accepted request refreshes `lasttime`, so a long search actually keeps the victim's session alive instead of letting it time out.

## Impact

A single guessed cookie grants the attacker the same authority as the logged-in administrator:

* **Confidentiality** — full configuration read (WAN/LAN, firewall, NAT, VPN, wireless), the system log, serial number, and the credentials stored in the configuration.
* **Integrity** — create additional administrator accounts (demonstrated: a new account that logs in with level 7), change the administrator password, add firewall/NAT/port-forward rules, enable remote management, install firmware.
* **Availability** — reboot, factory-reset or otherwise disable the device.

No credentials and no user interaction are required. The attack is remote (`AV:N`) and works from outside the victim's subnet as soon as any management interface is reachable, including WAN-side management, which Vigor routers offer as a supported feature.

## CVSS

**CVSS 3.1 — attacker can bound the login instant or read the uptime (LAN side / observed login):**

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8
```

**CVSS 3.1 — no uptime oracle, coarse bound only:**

```
CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = 8.1
```

## CWE

- [CWE-330: Use of Insufficiently Random Values](https://cwe.mitre.org/data/definitions/330.html) (primary)
- [CWE-340: Generation of Predictable Numbers or Identifiers](https://cwe.mitre.org/data/definitions/340.html)
- [CWE-331: Insufficient Entropy](https://cwe.mitre.org/data/definitions/331.html)

## Exploitation

`exp.py` (Python 3, standard library only) performs the complete chain:

1. obtain an upper bound on the device uptime (`--uptime`, or the unauthenticated portal status file, or the `Date:` header while the clock is still at the 2011 base);
2. walk the login uptime downwards, one candidate per request, until the device answers `status: -2` — at that point the cookie belongs to a **live administrator session**;
3. optionally prove authenticated access (dump the system log);
4. optionally create an additional administrator account through the hijacked session;
5. optionally verify that the new account logs in with `level 7`, and delete it again.

```bash
# The administrator is logged in over the WAN side, so the device recorded 10.99.0.2.
# The attacker reads the uptime from the portal socket (LAN side) and searches.
python3 exp.py --host http://192.168.1.1:8080 --victim-ip 10.99.0.2 --portal http://192.168.1.1:59887 --create-admin audit_demo --yes
```

Expected output (trimmed):

```
[*] uptime oracle: portal status file -> 417 s
[*] searching login uptime 432 .. 0  (user=admin, level=7, ip=10.99.0.2)
[+] hit at starttime=389 after 44 request(s), 1.5 s (30 req/s)
[+] SESSION_ID_VIGOR = 7:5DB90567E6E057724720848641FFF536
[+] proof of access: action=dumpSyslog -> 61443 bytes with the cookie, 83 without
[+] created administrator 'audit_demo' (status 0)
[+] login check: level=7, body=admin
```


https://github.com/user-attachments/assets/58046bfe-9dd4-432e-a7d6-a232f422dc36




Use it only against equipment you own or are explicitly authorised to test.

## Remediation

1. Generate `SESSION_ID_VIGOR` with a CSPRNG (`getrandom()` / `/dev/urandom`), at least 128 bits, and never derive it from time, addresses, user names or any other predictable value.
2. Bind each session to its originating client (address and/or a random per-session secret) and validate that binding on every request.
3. Store only a hash of the session identifier server-side, and compare in constant time.
4. Rotate the identifier on privilege changes and invalidate all sessions of a user when its password changes; expire idle sessions server-side.
5. Rate-limit and log repeated invalid-session lookups, and do not let unauthenticated requests keep a session alive.

## Timeline

| Date | Event |
|------|-------|
| 2026-10-08 | Weakness identified by static analysis of the firmware image |
| 2026-10-14 | Derivation reproduced under QEMU emulation; hijack PoC written |
| 2026-11-25 | Re-verified on firmware 1.5.1.9 over the WAN-side management interface |
| 2026-11-26 | Full chain executed (cookie forgery → authenticated read → new level-7 administrator) |
| 2026-11-26 | CVE ID requested |
