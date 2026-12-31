"""Runs the check against throwaway OpenSSL servers on this machine.

    python3 -m unittest discover tests
"""
import argparse
import csv
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import pqc_check as pqc

OPENSSL, _ = pqc.find_openssl()


class LocalServers(unittest.TestCase):
    def serve(self, key_options, *server_options):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        key, cert = os.path.join(folder.name, "k.pem"), os.path.join(folder.name, "c.pem")
        subprocess.run([OPENSSL, "req", "-x509", "-nodes", "-newkey", *key_options, "-keyout", key, "-out", cert,
                        "-subj", "/CN=test.localhost", "-days", "2"], check=True, capture_output=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        server = subprocess.Popen([OPENSSL, "s_server", "-accept", str(port), "-key", key, "-cert", cert, "-www",
                                   *server_options], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.terminate)
        for _ in range(50):
            try:
                socket.create_connection(("localhost", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        return pqc.check_server(OPENSSL, "test.localhost", port)

    def result(self, report, name):
        return next(f["result"] for f in report["findings"] if f["check"] == name)

    def test_hybrid_server_is_ready(self):
        report = self.serve(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        self.assertEqual(report["answer"], "yes")
        self.assertEqual(report["certificates"][0]["key"], "EC P-256")
        self.assertEqual(self.result(report, "Certificate"), "plan")
        self.assertEqual(self.result(report, "Certificate trust"), "fix")

    def test_classical_server_is_not_ready(self):
        report = self.serve(["rsa:2048"], "-groups", "X25519:P-256")
        self.assertEqual(report["answer"], "no")
        self.assertEqual(report["certificates"][0]["key"], "RSA 2048")

    def test_tls12_server_is_not_ready(self):
        self.assertEqual(self.serve(["rsa:2048"], "-tls1_2")["answer"], "no")

    def test_old_diffie_hellman_is_found(self):
        report = self.serve(["rsa:2048"], "-tls1_2", "-cipher", "ALL:@SECLEVEL=0")
        self.assertEqual(self.result(report, "Old Diffie-Hellman"), "fix")

    def test_old_tls_is_found(self):
        report = self.serve(["rsa:2048"], "-cipher", "ALL:@SECLEVEL=0")
        self.assertEqual(self.result(report, "Old TLS versions"), "fix")

    def test_post_quantum_certificate_is_safe(self):
        report = self.serve(["ML-DSA-65"])
        self.assertEqual(self.result(report, "Certificate"), "safe")

    def test_closed_port_is_unknown_not_a_no(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.assertEqual(pqc.check_server(OPENSSL, "test.localhost", port)["answer"], "unknown")


class Pieces(unittest.TestCase):
    def test_nist_dates(self):
        self.assertIn("2027", pqc.outlook("EC P-256")[1])
        self.assertIn("2032", pqc.outlook("EC P-384")[1])
        self.assertIn("2032", pqc.outlook("RSA 2048")[1])
        self.assertIn("disallowed", pqc.outlook("RSA 1024")[1])
        self.assertTrue(pqc.outlook("X25519MLKEM768")[0])
        self.assertFalse(pqc.outlook("X25519")[0])
        self.assertIsNone(pqc.outlook("EC brainpoolP256r1")[0])

    def test_bad_names_are_refused(self):
        for bad in ("-help.com", "localhost", "192.168.1.1", "a.com;ls", "a.com:0", "a.com:x", "https://a.com"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                pqc.parse_target(bad)
        self.assertEqual(pqc.parse_target("Example.com:8443"), ("example.com", 8443))

    def test_register_is_safe_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.csv")
            item = {"name": "=1+1", "use": "x", "quantum_safe": False, "nist": "n"}
            pqc.write_register(path, [{"host": "a.com", "port": 443, "algorithms": [item]}], "e")
            with open(path, newline="") as f:
                self.assertEqual(list(csv.DictReader(f))[0]["Algorithm"], "'=1+1")
            with self.assertRaises(FileExistsError):
                pqc.write_register(path, [], "e")


if __name__ == "__main__":
    unittest.main()
