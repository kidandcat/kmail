# Third-Party Notices

`kernite-mail` and the accompanying Kernite `std/` mail modules were written in
pure Kernite from scratch using the following permissively licensed references
for protocol behavior and RFC test vectors:

1. **Mox** (MIT License) — Reference for DKIM (including RFC 8463 Ed25519 +
   RSA-1024 test vectors from `dkim/dkim_test.go`), SPF, DMARC, and SMTP client/server
   behavior.
   Copyright (c) Mechiel Lukkien (mjl@ueber.net). Licensed under the MIT License.
   No Stalwart (AGPL) or GPL code was copied or translated.

2. **Go standard library** (BSD-3-Clause License) — Reference for `crypto/tls`,
   `crypto/rsa`, `crypto/ecdsa`, `mime`, and `net/smtp` wire behavior and edge cases.
   Copyright (c) The Go Authors.

3. **Mozilla Public Suffix List** (MPL-2.0) — Embedded in Kernite `std/dmarc.kn`
   (punycode-normalized ICANN + private domain rules, 10,637 rules).
   Source: https://publicsuffix.org/list/public_suffix_list.dat
   Licensed under the Mozilla Public License, v. 2.0 (https://mozilla.org/MPL/2.0/).

4. **Postfix** (IPL-1.0 / EPL-2.0) — Conceptual reference only for MTA delivery,
   defer/retry backoff, MX fallback, and DSN behavior; no Postfix source code is
   included.
