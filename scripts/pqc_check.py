#!/usr/bin/env python3
"""PQC Check by 2 Fours are 8.

Finds the public-key cryptography a server shows to every visitor, says which
parts a quantum computer would break, and starts the list you need to fix it.

    python3 pqc_check.py yourdomain.com api.yourdomain.com
    python3 pqc_check.py yourdomain.com --register register.csv

Needs Python 3.9+ and OpenSSL 3.5+. It only opens TLS connections, and it
changes nothing. Check only servers you run or have permission to test.

Copyright (c) 2026 2 Fours are 8. MIT License.
Guide: https://2fours8.com/blog/post-quantum-knowledge-base/
"""
import argparse
import csv
import datetime
import json
import os
import re
import shutil
import subprocess
import sys

VERSION = "1.0.0"
NIST = "https://csrc.nist.gov/projects/crypto-transitions"
NIST_READ_ON = "2026-12-31"
WAIT = 15  # seconds for each connection

# Post-quantum hybrids: the connection stays safe if either half holds.
HYBRIDS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")

NOW_2027 = "deprecated now; not allowed for new use after 31 Dec 2027"
LATER_2032 = "deprecated after 31 Dec 2028; planned to end after 31 Dec 2032"

HOST = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")

REGISTER = ["Where is it?", "Algorithm", "What is it used for?", "Quantum-safe?", "NIST dates",
            "What does it protect?", "Who owns it?", "What depends on it?", "How do we know?"]


# ---- What NIST says about each algorithm ----------------------------------

def outlook(algorithm):
    """(quantum_safe, NIST dates) for a name such as 'EC P-256' or 'RSA 2048'."""
    if algorithm in HYBRIDS:
        return True, "ML-KEM half is acceptable, no end date given"
    if algorithm.startswith(("ML-DSA", "SLH-DSA")):
        return True, "acceptable, no end date given"
    if algorithm.startswith("DSA"):
        return False, "already disallowed for signing; replace immediately"
    if algorithm in ("EC P-256", "EC P-224", "Ed25519"):
        return False, NOW_2027
    if algorithm in ("EC P-384", "EC P-521", "Ed448"):
        return False, LATER_2032
    size = re.fullmatch(r"(RSA|DH) (\d+)", algorithm)
    if size:
        return False, LATER_2032 if int(size[2]) >= 2048 else "already disallowed (under 2048 bits)"
    if algorithm.startswith("X25519"):
        return False, "not listed by name in the NIST timelines"
    return None, "not known to this tool; look it up"


# ---- Talking to OpenSSL ---------------------------------------------------

def find_openssl(wanted=None):
    """Path of an OpenSSL that knows the hybrid groups, or exit with help."""
    places = [wanted] if wanted else [
        shutil.which("openssl"), "/opt/homebrew/opt/openssl/bin/openssl",
        "/opt/homebrew/bin/openssl", "/usr/local/opt/openssl/bin/openssl"]
    for path in filter(None, places):
        try:
            text = subprocess.run([path, "version"], capture_output=True, text=True, timeout=WAIT).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        found = re.match(r"OpenSSL (\d+)\.(\d+)", text)
        if found and (int(found[1]), int(found[2])) >= (3, 5):
            return path, re.match(r"OpenSSL \S+", text)[0]
    sys.exit("This check needs OpenSSL 3.5 or later (the 'openssl' that comes with macOS is LibreSSL).\n"
             "macOS: brew install openssl    Or give a path: --openssl /path/to/openssl")


def dial(openssl, host, port, *options, starttls=None):
    """Open one TLS connection. state: 'open', 'refused' (server said no) or 'silent'."""
    command = [openssl, "s_client", "-connect", f"{host}:{port}", "-servername", host,
               "-verify_hostname", host, "-showcerts", *options]
    if starttls:
        command += ["-starttls", starttls]
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=WAIT)
    except subprocess.TimeoutExpired:
        return {"state": "silent", "text": ""}
    text = (done.stdout + done.stderr).decode("utf-8", "replace")
    cipher = re.search(r"Cipher is (\S+)", text)
    if cipher and cipher[1] != "(NONE)":
        return {"state": "open", "text": text}
    # Only an alert from the server counts as a refusal. Anything else (a
    # firewall, no route, an option this OpenSSL lacks) leaves the answer open.
    return {"state": "refused" if re.search(r"SSL alert number \d+", text) else "silent", "text": text}


def group_used(text):
    """Name of the key exchange OpenSSL reports."""
    found = re.search(r"Negotiated TLS1\.3 group: (\S+)", text)
    if found and found[1] != "NID:":
        return found[1]
    found = re.search(r"(?:Peer|Server) Temp Key: ([^\n]+)", text)
    if not found:
        return None
    parts = [p.strip() for p in found[1].split(",")]
    if parts[0] == "DH":
        return "DH " + parts[1].split()[0]
    return curve(parts[1]) if parts[0] == "ECDH" else parts[0]


def curve(name):
    known = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384",
             "secp521r1": "P-521", "secp224r1": "P-224"}
    return "EC " + known.get(name, name)


def read_certificate(openssl, pem):
    text = subprocess.run([openssl, "x509", "-noout", "-text", "-nameopt", "RFC2253"],
                          input=pem, capture_output=True, text=True, timeout=WAIT).stdout

    def field(pattern):
        found = re.search(pattern, text)
        return found[1].strip() if found else None

    kind = field(r"Public Key Algorithm: (\S+)") or "unknown"
    bits = field(r"Public-Key: \((\d+) bit") or "?"
    if kind == "id-ecPublicKey":
        key = curve(field(r"ASN1 OID: (\S+)") or "unknown curve")
    elif kind in ("rsaEncryption", "rsassaPss"):
        key = f"RSA {bits}"
    elif kind == "dsaEncryption":
        key = f"DSA {bits}"
    else:
        key = {"ED25519": "Ed25519", "ED448": "Ed448"}.get(kind.upper(), kind)
    return {"subject": field(r"Subject: ?([^\n]*)") or "(no name)", "issuer": field(r"Issuer: ?([^\n]*)"),
            "key": key, "ends": field(r"Not After ?: ([^\n]+)")}


# ---- Checking one server --------------------------------------------------

def finding(name, result, detail, next_step=""):
    """result: safe, exposed, fix, plan, ok or unknown."""
    return {"check": name, "result": result, "detail": detail, "next_step": next_step}


def check_server(openssl, host, port, starttls=None):
    def call(*options):
        return dial(openssl, host, port, *options, starttls=starttls)

    report = {"host": host, "port": port, "answer": "unknown", "findings": [], "algorithms": []}
    findings, algorithms = report["findings"], report["algorithms"]
    normal = call()
    if normal["state"] != "open":
        findings.append(finding("Connection", "unknown", "could not open a TLS connection",
                                "Check the name, the port and your firewall, then try again."))
        return report

    # 1. Key exchange: this decides whether recorded traffic can be opened later.
    tries = {group: call("-tls1_3", "-groups", group)["state"] for group in HYBRIDS}
    accepted = [group for group, state in tries.items() if state == "open"]
    if accepted:
        report["answer"] = "yes"
        findings.append(finding("Key exchange", "safe", "accepts " + ", ".join(accepted)))
    elif tries["X25519MLKEM768"] == "refused":
        report["answer"] = "no"
        findings.append(finding(
            "Key exchange", "exposed", "refuses every post-quantum hybrid tested",
            "Do this first. Turn on X25519MLKEM768: upgrade the server to OpenSSL 3.5 or later, or use a CDN "
            "or load balancer that supports it. Older browsers keep working."))
    else:
        findings.append(finding("Key exchange", "unknown", "no clear answer to a post-quantum connection",
                                "A firewall may be dropping the larger first message. Try from another network."))
    algorithms += [{"name": group, "use": "Key exchange"} for group in accepted]

    fallback = call("-groups", "X25519:P-256:P-384:P-521")
    if fallback["state"] == "open":
        old = group_used(fallback["text"])
        if old:
            algorithms.append({"name": old, "use": "Key exchange for older clients"})
            findings.append(finding("Older clients", "plan", f"can still connect with {old}; that traffic is not quantum-safe",
                                    "Keep it for now. Find out which clients still need it."))

    # 2. Old Diffie-Hellman and old TLS versions.
    dh = call("-tls1_2", "-cipher", "kDHE:@SECLEVEL=0")
    if dh["state"] == "open":
        name = group_used(dh["text"]) or "DH"
        algorithms.append({"name": name, "use": "Key exchange (old DHE suites)"})
        findings.append(finding("Old Diffie-Hellman", "fix", f"accepts {name}",
                                "Turn off the DHE cipher suites. This tool cannot see whether the group is one of "
                                "the types NIST already disallows."))
    else:
        findings.append(finding("Old Diffie-Hellman", "ok" if dh["state"] == "refused" else "unknown",
                                "off" if dh["state"] == "refused" else "could not test"))
    versions = {label: call(flag, "-cipher", "ALL:@SECLEVEL=0")["state"]
                for label, flag in (("TLS 1.0", "-tls1"), ("TLS 1.1", "-tls1_1"))}
    on = [label for label, state in versions.items() if state == "open"]
    if on:
        findings.append(finding("Old TLS versions", "fix", "accepts " + " and ".join(on),
                                "Set the minimum version to TLS 1.2. Post-quantum key exchange needs TLS 1.3."))
    else:
        clear = all(state == "refused" for state in versions.values())
        findings.append(finding("Old TLS versions", "ok" if clear else "unknown", "off" if clear else "could not test"))

    # 3. Certificates: they prove identity, so they matter from the day a
    #    quantum computer exists. Traffic recorded today does not depend on them.
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", normal["text"], re.S)
    chain = [read_certificate(openssl, pem) for pem in pems]
    report["certificates"] = chain
    for place, cert in enumerate(chain):
        use = "Server certificate" if place == 0 else "Certificate authority"
        algorithms.append({"name": cert["key"], "use": f"{use}: {cert['subject']}"})
    if chain:
        safe, dates = outlook(chain[0]["key"])
        findings.append(finding(
            "Certificate", {True: "safe", False: "plan", None: "unknown"}[safe],
            f"{chain[0]['key']}, {dates}. Issued by {chain[0]['issuer']}, ends {chain[0]['ends']}",
            "" if safe else "Ask your certificate provider for its post-quantum (ML-DSA) plan. If you follow US "
                            "federal rules, plan a move off P-256 before the end of 2027."))
    trust = re.search(r"Verify return code: (\d+) \(([^)]*)\)", normal["text"])
    if trust and trust[1] != "0":
        findings.append(finding("Certificate trust", "fix", trust[2],
                                "Fix this whatever you do about quantum. If the issuer is your own company, a proxy on "
                                "your network answered instead of the server: run the check from another network."))
    for item in algorithms:
        item["quantum_safe"], item["nist"] = outlook(item["name"])
    return report


# ---- Output ---------------------------------------------------------------

ANSWER = {"yes": "YES, new connections can be quantum-safe",
          "no": "NO, traffic recorded today could be opened later",
          "unknown": "UNKNOWN, the check got no clear answer"}


def show(report):
    print(f"\n{report['host']}:{report['port']}\n  Post-quantum key exchange: {ANSWER[report['answer']]}\n")
    for f in report["findings"]:
        print(f"  {f['result'].upper():<8} {f['check']}: {f['detail']}")
        if f["next_step"]:
            print(f"           Next: {f['next_step']}")


def write_register(path, reports, evidence):
    """One row for each algorithm found. The blank columns are for people to fill in."""
    with open(path, "x", newline="", encoding="utf-8") as out:
        sheet = csv.writer(out)
        sheet.writerow(REGISTER)
        for report in reports:
            for item in report["algorithms"]:
                safe = {True: "yes", False: "no", None: "unknown"}[item["quantum_safe"]]
                row = [f"{report['host']}:{report['port']}", item["name"], item["use"], safe,
                       item["nist"], "", "", "", evidence]
                # Certificate names come from the server; stop spreadsheets running them as formulas.
                sheet.writerow(["'" + cell if cell.startswith(("=", "+", "-", "@", "\t", "\r")) else cell for cell in row])


def parse_target(text):
    host, _, port = text.strip().lower().partition(":")
    if not HOST.fullmatch(host) or (port and not (port.isdigit() and 0 < int(port) < 65536)):
        raise argparse.ArgumentTypeError(f"{text!r}: use a name such as example.com or example.com:8443")
    return host, int(port or 443)


def main():
    cli = argparse.ArgumentParser(description="PQC Check by 2 Fours are 8: is this server ready for post-quantum cryptography?",
                                  epilog="Exit code: 0 all ready, 1 at least one is not, 2 no clear answer.")
    cli.add_argument("servers", nargs="+", type=parse_target, metavar="host[:port]")
    cli.add_argument("--register", metavar="FILE.csv", help="save the list of algorithms found, with blanks for owner and dependencies")
    cli.add_argument("--json", action="store_true", help="print JSON")
    cli.add_argument("--starttls", choices=["smtp", "imap", "pop3", "postgres", "mysql", "ldap", "xmpp", "ftp"], help="for servers that start without TLS, such as mail")
    cli.add_argument("--openssl", metavar="PATH", help="the OpenSSL to use (3.5 or later)")
    cli.add_argument("--version", action="version", version=f"PQC Check by 2 Fours are 8 {VERSION}")
    options = cli.parse_args()
    if options.register and os.path.exists(options.register):
        cli.error(f"{options.register} already exists; choose another name so your notes are not lost")

    openssl, build = find_openssl(options.openssl)
    today = datetime.date.today().isoformat()
    evidence = f"PQC Check {VERSION} with {build}, {today}"
    reports = [check_server(openssl, host, port, options.starttls) for host, port in options.servers]

    if options.json:
        print(json.dumps({"tool": "PQC Check by 2 Fours are 8", "version": VERSION, "date": today, "openssl": build,
                          "nist_source": NIST, "nist_read_on": NIST_READ_ON, "servers": reports}, indent=2))
    else:
        print(f"PQC Check by 2 Fours are 8 {VERSION} ({build}, {today})")
        for report in reports:
            show(report)
        print(f"\nNIST dates: {NIST} (read {NIST_READ_ON}; NIST can change them)"
              "\nThis sees only the public front door. Behind a CDN, that is the CDN and not your own server.")
    if options.register:
        write_register(options.register, reports, evidence)
        print(f"Register saved to {options.register}. Fill in the blank columns with your team.", file=sys.stderr)
    answers = {report["answer"] for report in reports}
    return 1 if "no" in answers else 2 if "unknown" in answers else 0


if __name__ == "__main__":
    sys.exit(main())
