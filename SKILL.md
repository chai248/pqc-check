---
name: pqc-check
description: PQC Check by 2 Fours are 8. Tests whether a website, API, MCP or mail server is ready for post-quantum cryptography, explains the result with NIST's current dates, and starts a register of every algorithm found, what it protects and who owns it. Use for "PQC check", "am I post-quantum ready", "is my site quantum-safe", "do we still use RSA or P-256", or questions about harvest now, decrypt later. Read-only.
license: MIT
metadata:
  author: 2 Fours are 8
  version: "1.0.0"
---

# PQC Check

Answer two questions for the user: can traffic recorded today be opened later,
and where is the old cryptography that has to be replaced?

## 1. Agree on the servers

Look in the project for public hostnames (deployment config, README, API and
MCP URLs). Show the list and ask the user to confirm that they run these
servers or have permission to test them. Do not test anything else.

## 2. Run it

```bash
python3 scripts/pqc_check.py example.com api.example.com --register register.csv
```

The path is relative to this file. It needs Python 3.9+ and OpenSSL 3.5+. Add
`--json` for structured output. For mail, use for example
`mail.example.com:587 --starttls smtp`. Exit code 1 means a server is not
ready and 2 means there was no clear answer; neither is a crash.

## 3. Explain it, in this order

1. **Key exchange.** This is the urgent part. If it is exposed, traffic
   recorded today could be opened by a future quantum computer.
2. **Anything marked FIX.** These are weak today, quantum or not.
3. **Certificates.** Less urgent: a certificate proves identity at the moment
   of connecting, so it cannot be broken after the fact. Browsers do not yet
   accept post-quantum certificates from public authorities, so the step now
   is to ask the provider for its plan.
4. **What the check cannot see:** servers behind a CDN, VPNs, SSH, databases,
   code signing, stored files and supplier products.

Use plain words. Report `unknown` as unknown. Do not say a company is
"quantum-safe" because its website passed.

## 4. Fill in the register

The register has one row for each algorithm. Three columns are blank because
no scan can fill them: what it protects, who owns it, what depends on it. Ask
the user, or look in documents they point you to and note the source. Never
guess, and never put keys or passwords in it. It is a map of weak points, so
remind the user to control who can read it.

Changing a server is a separate task. Start it only if the user asks.

## NIST dates (read 31 December 2026)

Source: https://csrc.nist.gov/projects/crypto-transitions . NIST can change
these, so open the page before quoting a date in anything formal.

| Algorithm | Status |
|---|---|
| DSA signing; Diffie-Hellman with FIPS 186-type parameters | Disallowed now |
| P-256, Ed25519 and other curves under 384 bits | Deprecated now, disallowed after 2027 |
| RSA 2048+, P-384, P-521, safe-prime Diffie-Hellman 2048+ | Deprecated after 2028, planned to be disallowed after 2032 |
| ML-KEM, ML-DSA, SLH-DSA | Acceptable |

There are exceptions for checking old signatures and recovering data that is
already protected. An older algorithm can also stay as one half of an approved
hybrid. X25519 is not listed by name. US national security systems follow
separate rules (CNSA 2.0).

More: https://2fours8.com/blog/post-quantum-knowledge-base/
