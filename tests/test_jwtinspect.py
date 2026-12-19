import base64
import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import jwtinspect  # noqa: E402

NOW = 1_800_000_000  # fixed "now" so the tests do not depend on the clock
HOUR = 3600
DAY = 86400

# Built from pieces so this file holds no real-looking secret strings.
FAKE_PEM_LINE = "-----BEGIN RSA " + "PRIVATE KEY-----"
FAKE_AWS_ID = "AKIA" + "ABCDEFGHIJKLMNOP"


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make(header, payload, secret=None, alg_for_sig="HS256"):
    """Build a fake token. With a secret it is HMAC signed, otherwise the signature is empty."""
    h = b64(json.dumps(header).encode())
    p = b64(json.dumps(payload).encode())
    signature = ""
    if secret is not None:
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg_for_sig]
        signature = b64(hmac.new(secret.encode(), (h + "." + p).encode(), digest).digest())
    return "%s.%s.%s" % (h, p, signature)


GOOD_CLAIMS = {"iss": "https://issuer.example", "aud": "demo-api", "sub": "u1",
               "iat": NOW - 60, "exp": NOW + HOUR}
STRONG = "q7Vx!n3Lr0pZk9-demo-not-guessable"


def codes(token, **kwargs):
    kwargs.setdefault("now", NOW)
    return {item["code"] for item in jwtinspect.inspect_token(token, **kwargs)["findings"]}


def find(token, code, **kwargs):
    kwargs.setdefault("now", NOW)
    for item in jwtinspect.inspect_token(token, **kwargs)["findings"]:
        if item["code"] == code:
            return item
    return None


class DecodeTests(unittest.TestCase):
    def test_decodes_header_and_payload(self):
        token = make({"alg": "HS256", "typ": "JWT"}, GOOD_CLAIMS, STRONG)
        result = jwtinspect.inspect_token(token, now=NOW)
        self.assertEqual(result["header"]["alg"], "HS256")
        self.assertEqual(result["payload"]["sub"], "u1")
        self.assertTrue(result["signature_present"])

    def test_bearer_prefix_and_whitespace(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, STRONG)
        self.assertEqual(jwtinspect.parse_token("  Bearer " + token + "\n")["payload"]["sub"], "u1")

    def test_bad_tokens_raise(self):
        for bad in ("", "abc", "a.b", "a.b.c.d", "a.b.c.d.e", "!!!.???.###"):
            with self.assertRaises(jwtinspect.TokenError, msg=bad):
                jwtinspect.parse_token(bad)

    def test_payload_must_be_an_object(self):
        token = b64(b'{"alg":"HS256"}') + "." + b64(b"[1,2]") + "."
        with self.assertRaises(jwtinspect.TokenError):
            jwtinspect.parse_token(token)

    def test_clean_token_has_no_serious_findings(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, STRONG)
        result = jwtinspect.inspect_token(token, now=NOW)
        self.assertEqual(jwtinspect.exit_code(result), 0)
        self.assertEqual(result["counts"]["critical"] + result["counts"]["high"] + result["counts"]["medium"], 0)


class AlgorithmTests(unittest.TestCase):
    def test_alg_none_is_critical(self):
        token = make({"alg": "none"}, GOOD_CLAIMS)
        self.assertEqual(find(token, "alg-none")["severity"], "critical")

    def test_alg_none_case_variants(self):
        self.assertIn("alg-none", codes(make({"alg": "NoNe"}, GOOD_CLAIMS)))

    def test_missing_alg(self):
        self.assertEqual(find(make({"typ": "JWT"}, GOOD_CLAIMS), "alg-missing")["severity"], "high")

    def test_empty_signature_with_real_alg(self):
        self.assertIn("no-signature", codes(make({"alg": "RS256"}, GOOD_CLAIMS)))

    def test_unknown_alg(self):
        self.assertIn("alg-unknown", codes(make({"alg": "XX999"}, GOOD_CLAIMS, STRONG)))

    def test_short_secret_found_by_brute_force(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, "ab1")
        item = find(token, "weak-secret")
        self.assertEqual(item["severity"], "critical")
        self.assertIn("'ab1'", item["detail"])

    def test_common_secret_found_for_each_hmac_alg(self):
        for alg in ("HS256", "HS384", "HS512"):
            token = make({"alg": alg}, GOOD_CLAIMS, "changeme", alg_for_sig=alg)
            self.assertIn("weak-secret", codes(token), alg)

    def test_empty_secret(self):
        item = find(make({"alg": "HS256"}, GOOD_CLAIMS, ""), "weak-secret")
        self.assertIn("empty string", item["detail"])

    def test_wordlist_needed_for_a_custom_secret(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, "tigerlily")
        self.assertNotIn("weak-secret", codes(token))
        self.assertIn("weak-secret", codes(token, wordlist=["sunshine", "tigerlily"]))

    def test_strong_secret_is_not_flagged(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, STRONG)
        self.assertNotIn("weak-secret", codes(token))
        self.assertIn("secret-not-guessed", codes(token))


class TimeTests(unittest.TestCase):
    def claims(self, **changes):
        claims = dict(GOOD_CLAIMS)
        claims.update(changes)
        return claims

    def token(self, claims):
        return make({"alg": "HS256"}, claims, STRONG)

    def test_missing_exp(self):
        claims = dict(GOOD_CLAIMS)
        del claims["exp"]
        self.assertEqual(find(self.token(claims), "exp-missing")["severity"], "medium")

    def test_expired(self):
        self.assertIn("expired", codes(self.token(self.claims(exp=NOW - 10))))

    def test_lifetime_grades(self):
        cases = ((2 * HOUR, None), (2 * DAY, "low"), (60 * DAY, "medium"), (400 * DAY, "high"))
        for lifetime, expected in cases:
            item = find(self.token(self.claims(iat=NOW, exp=NOW + lifetime)), "exp-long")
            self.assertEqual(item["severity"] if item else None, expected, lifetime)

    def test_nbf_in_future(self):
        self.assertEqual(find(self.token(self.claims(nbf=NOW + HOUR)), "nbf-future")["severity"], "medium")

    def test_nbf_in_past_is_fine(self):
        self.assertNotIn("nbf-future", codes(self.token(self.claims(nbf=NOW - HOUR))))

    def test_nbf_after_exp(self):
        self.assertIn("nbf-after-exp", codes(self.token(self.claims(nbf=NOW + 2 * HOUR, exp=NOW + HOUR))))

    def test_non_numeric_exp(self):
        self.assertIn("exp-invalid", codes(self.token(self.claims(exp="tomorrow"))))

    def test_huge_exp_does_not_crash(self):
        self.assertIn("exp-long", codes(self.token(self.claims(exp=10 ** 18))))

    def test_missing_iss_and_aud(self):
        found = codes(self.token({"sub": "u1", "exp": NOW + HOUR}))
        self.assertTrue({"iss-missing", "aud-missing"} <= found)


class HeaderTests(unittest.TestCase):
    def token(self, **extra):
        header = {"alg": "HS256"}
        header.update(extra)
        return make(header, GOOD_CLAIMS, STRONG)

    def test_kid_injection_variants(self):
        bad = ["../../dev/null", "/etc/passwd", "k1' OR 1=1 --", "k1; ls", "x|id", "http://evil.example/key", "a%00b"]
        for kid in bad:
            self.assertIn("kid-injection", codes(self.token(kid=kid)), kid)

    def test_plain_kid_is_fine(self):
        for kid in ("key-2026-01", "abc123", "prod_rsa_1"):
            self.assertNotIn("kid-injection", codes(self.token(kid=kid)), kid)

    def test_jku_x5u_jwk_x5c(self):
        self.assertEqual(find(self.token(jku="https://keys.example/jwks.json"), "header-jku")["severity"], "high")
        self.assertIn("plain http", find(self.token(x5u="http://keys.example/c.pem"), "header-x5u")["detail"])
        self.assertIn("header-jwk", codes(self.token(jwk={"kty": "oct", "k": "AAAA"})))
        self.assertIn("header-x5c", codes(self.token(x5c=["MIIB"])))


class ClaimTests(unittest.TestCase):
    def token(self, **extra):
        claims = dict(GOOD_CLAIMS)
        claims.update(extra)
        return make({"alg": "HS256"}, claims, STRONG)

    def test_secret_like_claim_names(self):
        for name in ("password", "client_secret", "api_key", "private_key", "userPassword"):
            self.assertIn("claim-secret", codes(self.token(**{name: "x"})), name)

    def test_nested_claims_are_checked(self):
        self.assertIn("claim-secret", codes(self.token(profile={"db": {"password": "x"}})))

    def test_pii_claims(self):
        self.assertEqual(find(self.token(ssn="000-00-0000"), "claim-pii")["severity"], "medium")
        self.assertIn("claim-pii", codes(self.token(phone="+0000000")))

    def test_value_patterns(self):
        self.assertIn("value-secret", codes(self.token(note=FAKE_PEM_LINE + "\nabc")))
        self.assertIn("value-secret", codes(self.token(note=FAKE_AWS_ID)))
        self.assertIn("value-pii", codes(self.token(sub="someone@example.com")))

    def test_ordinary_claims_are_quiet(self):
        found = codes(self.token(scope="read write", token_use="access", auth_time=NOW - 5))
        self.assertFalse({"claim-secret", "claim-token", "claim-pii"} & found)


class VerifyTests(unittest.TestCase):
    def test_correct_secret(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, STRONG)
        result = jwtinspect.inspect_token(token, now=NOW, verify_secret=STRONG)
        self.assertIs(result["verified"], True)

    def test_wrong_secret(self):
        token = make({"alg": "HS512"}, GOOD_CLAIMS, STRONG, alg_for_sig="HS512")
        result = jwtinspect.inspect_token(token, now=NOW, verify_secret="wrong")
        self.assertIs(result["verified"], False)
        self.assertIn("verify-failed", {item["code"] for item in result["findings"]})

    def test_not_hmac_is_skipped(self):
        token = make({"alg": "RS256"}, GOOD_CLAIMS)
        result = jwtinspect.inspect_token(token, now=NOW, verify_secret="x")
        self.assertIsNone(result["verified"])

    def test_not_requested_means_none(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, STRONG)
        self.assertIsNone(jwtinspect.inspect_token(token, now=NOW)["verified"])


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(ROOT / "jwtinspect.py")] + list(args),
                              input=stdin, capture_output=True, text=True)

    def test_json_output_and_exit_code(self):
        token = make({"alg": "none"}, GOOD_CLAIMS)
        done = self.run_cli(token, "--json", "--now", str(NOW))
        self.assertEqual(done.returncode, 1)
        data = json.loads(done.stdout)
        self.assertEqual(data["findings"][0]["code"], "alg-none")
        self.assertEqual(data["counts"]["critical"], 1)

    def test_stdin_input_and_clean_exit(self):
        token = make({"alg": "HS256"}, GOOD_CLAIMS, STRONG)
        done = self.run_cli("-", "--now", str(NOW), stdin=token + "\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("FINDINGS", done.stdout)

    def test_bad_token_exits_2(self):
        done = self.run_cli("not-a-token")
        self.assertEqual(done.returncode, 2)
        self.assertIn("error:", done.stderr)

    def test_wordlist_file(self):
        words = Path(tempfile.mkdtemp()) / "words.txt"
        words.write_text("one\ntigerlily\n", encoding="utf-8")
        token = make({"alg": "HS256"}, GOOD_CLAIMS, "tigerlily")
        done = self.run_cli(token, "--wordlist", str(words), "--now", str(NOW))
        self.assertIn("guessable", done.stdout)
        self.assertEqual(self.run_cli(token, "--wordlist", "/no/such/file").returncode, 2)

    def test_huge_token_is_refused_fast(self):
        token = make({"alg": "HS256"}, {"pad": "x" * 40000}, STRONG)
        done = self.run_cli(token)
        self.assertEqual(done.returncode, 2)
        self.assertIn("too large", done.stderr)
        done = self.run_cli("-", stdin=token * 3)
        self.assertEqual(done.returncode, 2)

    def test_deep_nesting_is_refused(self):
        deep = {"a": 1}
        for _ in range(jwtinspect.MAX_DEPTH + 1):
            deep = {"a": deep}
        done = self.run_cli(make({"alg": "HS256"}, deep, STRONG))
        self.assertEqual(done.returncode, 2)
        self.assertIn("nested more than", done.stderr)
        self.assertNotIn("Traceback", done.stderr)

    def test_nesting_inside_the_limit_is_accepted(self):
        deep = {"a": 1}
        for _ in range(10):
            deep = {"a": deep}
        done = self.run_cli(make({"alg": "HS256"}, dict(GOOD_CLAIMS, nest=deep), STRONG), "--now", str(NOW))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_python_json_recursion_is_a_clean_error(self):
        h = b64(b'{"alg":"HS256"}')
        p = b64(b'{"a":' * 50000 + b"1" + b"}" * 50000)
        done = self.run_cli("%s.%s.sig" % (h, p))
        self.assertEqual(done.returncode, 2)
        self.assertNotIn("Traceback", done.stderr)

    def test_infinite_times_do_not_crash(self):
        token = make({"alg": "HS256"}, {"iat": -1e999, "exp": 1e999}, STRONG)
        done = self.run_cli(token, "--now", str(NOW))
        self.assertNotIn("Traceback", done.stderr)
        self.assertEqual(done.returncode, 1)

    def test_version_flag(self):
        done = self.run_cli("--version")
        self.assertEqual(done.returncode, 0)
        self.assertIn(jwtinspect.VERSION, done.stdout)

    def test_closed_pipe_is_quiet(self):
        proc = subprocess.Popen([sys.executable, str(ROOT / "jwtinspect.py"),
                                 make({"alg": "none"}, GOOD_CLAIMS)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdout.close()
        _, err = proc.communicate()
        self.assertNotIn(b"Traceback", err)

    def test_sample_token(self):
        token = (ROOT / "samples" / "weak-hs256.jwt").read_text().strip()
        words = ROOT / "samples" / "wordlist.txt"
        done = self.run_cli(token, "--wordlist", str(words), "--json")
        found = {item["code"] for item in json.loads(done.stdout)["findings"]}
        self.assertIn("weak-secret", found)


if __name__ == "__main__":
    unittest.main()
