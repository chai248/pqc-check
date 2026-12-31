# PQC Check by 2 Fours are 8

Is your website, API or mail server ready for post-quantum cryptography (PQC)?
This free tool checks it, explains the result in plain words, and starts the
list of old encryption you will need to replace.

Attackers can record encrypted traffic today and open it when a large enough
quantum computer exists. This is called "harvest now, decrypt later".

## Run it

You need Python 3.9+ and OpenSSL 3.5+ (on a Mac: `brew install openssl`).

```bash
git clone https://github.com/chai248/pqc-check
cd pqc-check
python3 scripts/pqc_check.py yourdomain.com
```

Check only servers you run or have permission to test. The tool opens TLS
connections and changes nothing.

| Option | What it does |
|---|---|
| `--register register.csv` | Saves every algorithm found, with columns for owner and dependencies |
| `--json` | Prints JSON for other tools |
| `--starttls smtp` | Checks a mail server, for example `mail.yourdomain.com:587` |

The exit code is 0 if every server is ready, 1 if one is not, and 2 if there
was no clear answer, so you can run it in a build pipeline.

## Use it with Claude Code

```bash
git clone https://github.com/chai248/pqc-check ~/.claude/skills/pqc-check
```

Then ask: "Is my site post-quantum ready?"

## What it checks

- Post-quantum key exchange: X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024
- What older clients fall back to
- Old Diffie-Hellman, TLS 1.0 and TLS 1.1
- The algorithm of each certificate the server sends, with NIST's dates

## What it cannot see

It sees only the public front door. If you use a CDN, it tests the CDN and not
the server behind it. It does not see VPNs, SSH, databases, stored files, code
signing or supplier products. A pass here does not make a company quantum-safe.

## Learn more

- [Organization Context × AI Agents × Post-Quantum Migration](https://2fours8.com/blog/post-quantum-knowledge-base/)
- [NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions)

## Tests

```bash
python3 -m unittest discover tests
```

## Credit and licence

MIT, copyright 2026 2 Fours are 8. The idea of offering this as a Claude
Code skill came from Daniel Ávila's
[post-quantum-cryptography-check](https://github.com/davila7/claude-code-templates),
which also covers security headers, DNS and Cloudflare settings. This tool is
separately written and works in a different way.
