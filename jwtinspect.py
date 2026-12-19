#!/usr/bin/env python3
"""JWTInspector: decode a JWT offline and flag common weaknesses.

Standard library only. Nothing is sent over the network. The signature is not
verified unless --verify-secret is given, and then only HMAC (HS256/384/512).
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import itertools
import json
import os
import re
import string
import sys
import time
from datetime import datetime, timezone

SEVERITIES = ("critical", "high", "medium", "low", "info")
FAIL_AT = ("critical", "high", "medium")
HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
KNOWN_ALGS = set(HMAC_ALGS) | {
    "RS256", "RS384", "RS512", "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512", "EdDSA", "ES256K",
}
DAY = 86400
LONG_LIFETIMES = ((365 * DAY, "high"), (30 * DAY, "medium"), (DAY, "low"))

# Common weak secrets, checked offline against HMAC tokens.
WEAK_SECRETS = [
    "", "secret", "secret123", "secretkey", "secret-key", "secret_key", "supersecret", "super-secret",
    "supersecretkey", "mysecret", "my-secret", "my_secret", "mysecretkey", "password", "password1",
    "password123", "passw0rd", "changeme", "change-me", "admin", "admin123", "root", "jwt", "jwt-secret",
    "jwt_secret", "jwtsecret", "jwtsecretkey", "jwt-key", "token", "tokensecret", "key", "private",
    "test", "testing", "test123", "demo", "default", "example", "your-256-bit-secret", "your-secret",
    "your_secret_key", "yoursecret", "123456", "12345678", "123456789", "1234567890", "qwerty", "letmein",
    "welcome", "s3cr3t", "s3cret", "hunter2", "abc123", "iloveyou", "dev", "development", "prod", "HS256",
    "shhhhh", "keyboard cat", "app-secret", "appsecret", "api-secret", "apisecret", "signing-key",
]
BRUTE_CHARS = string.ascii_lowercase + string.digits
BRUTE_MAX_LEN = 3
VERSION = "1.0.0"
MAX_TOKEN_CHARS = 32_768  # real tokens are a few KB; the secret check hashes the whole token once per guess
MAX_DEPTH = 64

KID_PATTERNS = (
    ("path traversal", re.compile(r"\.\.[/\\]|^/|^[a-zA-Z]:\\|/dev/|/etc/|/proc/", re.I)),
    ("SQL injection", re.compile(r"'|\"|--|;|\bunion\b|\bselect\b|\bor\b\s+\d|\bdrop\b", re.I)),
    ("command injection", re.compile(r"[|`]|\$\(|&&|;\s*\w")),
    ("URL", re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)),
    ("null byte", re.compile(r"\x00|%00")),
)
SECRET_KEYS = re.compile(r"pass(word|wd)?$|^pwd$|secret|private[_-]?key|api[_-]?key|apikey|access[_-]?key|credential", re.I)
TOKEN_KEYS = re.compile(r"(^|[_-])(token|auth)([_-]|$)", re.I)
PII_HIGH_KEYS = re.compile(r"ssn|social[_-]?security|credit[_-]?card|card[_-]?number|\bcvv\b|passport", re.I)
PII_LOW_KEYS = re.compile(r"e[-_]?mail|phone|mobile|birth|dob|address|salary", re.I)
VALUE_PATTERNS = (
    ("critical", "a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("high", "an AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("high", "a GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("low", "an email address", re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")),
)


class TokenError(ValueError):
    """The input is not a decodable JWT."""


def b64url_decode(segment):
    text = segment.strip()
    if re.search(r"[^A-Za-z0-9_-]", text):
        raise TokenError("segment is not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise TokenError("segment is not valid base64url: %s" % exc)


def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_json(segment, name):
    raw = b64url_decode(segment)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TokenError("%s is not valid JSON: %s" % (name, exc))
    except RecursionError:
        raise TokenError("%s is nested more than %d levels" % (name, MAX_DEPTH))
    if not isinstance(value, dict):
        raise TokenError("%s must be a JSON object" % name)
    if too_deep(value):
        raise TokenError("%s is nested more than %d levels" % (name, MAX_DEPTH))
    return value


def too_deep(value):
    """True when dicts and lists nest deeper than MAX_DEPTH (checked without recursion)."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > MAX_DEPTH:
                return True
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in children)
    return False


def parse_token(token):
    """Split and decode a token. Returns header, payload, signature and signing input."""
    text = (token or "").strip()
    if text.lower().startswith("bearer "):
        text = text[7:].strip()
    if not text:
        raise TokenError("empty token")
    if len(text) > MAX_TOKEN_CHARS:
        raise TokenError("token is too large (limit %d characters)" % MAX_TOKEN_CHARS)
    parts = text.split(".")
    if len(parts) == 5:
        raise TokenError("this looks like an encrypted token (JWE); only signed tokens (JWS) can be decoded")
    if len(parts) != 3:
        raise TokenError("expected 3 dot-separated parts, found %d" % len(parts))
    header = decode_json(parts[0], "header")
    payload = decode_json(parts[1], "payload")
    signature = b64url_decode(parts[2]) if parts[2] else b""
    return {
        "header": header,
        "payload": payload,
        "signature": signature,
        "signing_input": (parts[0] + "." + parts[1]).encode("ascii"),
    }


def finding(severity, code, title, detail=""):
    return {"severity": severity, "code": code, "title": title, "detail": detail}


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def fmt_time(seconds):
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return "out of range"


def fmt_span(seconds):
    try:
        seconds = int(abs(seconds))
    except (OverflowError, ValueError):  # infinity or NaN
        return "an out-of-range time"
    if seconds >= DAY:
        return "%.1f days" % (seconds / DAY)
    if seconds >= 3600:
        return "%.1f hours" % (seconds / 3600)
    return "%d seconds" % seconds


def hmac_digest(alg, secret, signing_input):
    return hmac.new(secret, signing_input, HMAC_ALGS[alg]).digest()


def guess_secret(alg, signing_input, signature, wordlist=None):
    """Try weak secrets against an HMAC token. Returns the secret text or None."""
    def matches(candidate):
        return hmac.compare_digest(hmac_digest(alg, candidate.encode("utf-8"), signing_input), signature)

    for candidate in WEAK_SECRETS:
        if matches(candidate):
            return candidate
    for word in wordlist or ():
        if matches(word):
            return word
    for length in range(1, BRUTE_MAX_LEN + 1):
        for combo in itertools.product(BRUTE_CHARS, repeat=length):
            candidate = "".join(combo)
            if matches(candidate):
                return candidate
    return None


def check_algorithm(header, parsed, wordlist, findings):
    alg = header.get("alg")
    signature = parsed["signature"]
    if alg is None:
        findings.append(finding("high", "alg-missing", "No alg in the header", "The verifier has to guess the algorithm."))
        return
    if not isinstance(alg, str):
        findings.append(finding("medium", "alg-invalid", "alg is not a string", "Got %r." % (alg,)))
        return
    if alg.lower() == "none":
        extra = " The token even carries a signature part." if signature else ""
        findings.append(finding("critical", "alg-none", "Algorithm is none",
                                "The token is unsigned, so anyone can forge it." + extra))
        return
    if not signature:
        findings.append(finding("high", "no-signature", "Signature part is empty",
                                "Algorithm is %s but the token has no signature." % alg))
    if alg in HMAC_ALGS and signature:
        secret = guess_secret(alg, parsed["signing_input"], signature, wordlist)
        if secret is not None:
            shown = "(empty string)" if secret == "" else repr(secret)
            findings.append(finding("critical", "weak-secret", "%s secret is guessable" % alg,
                                    "The token verifies with the secret %s." % shown))
        else:
            checked = "the built-in list, secrets up to %d lowercase letters or digits" % BRUTE_MAX_LEN
            if wordlist:
                checked += ", and your wordlist (%d entries)" % len(wordlist)
            findings.append(finding("info", "secret-not-guessed", "Secret was not guessed",
                                    "Checked %s. This does not prove the secret is strong." % checked))
    elif alg not in KNOWN_ALGS:
        findings.append(finding("medium", "alg-unknown", "Unusual algorithm %r" % alg,
                                "It is not one of the standard JWS algorithms."))


def check_header(header, findings):
    kid = header.get("kid")
    if kid is not None:
        if not isinstance(kid, str):
            findings.append(finding("low", "kid-type", "kid is not a string", "Got %r." % (kid,)))
        else:
            for label, pattern in KID_PATTERNS:
                if pattern.search(kid):
                    findings.append(finding("high", "kid-injection", "kid looks like %s" % label,
                                            "kid = %r. If the verifier uses kid in a file path, query or command, it can be abused." % kid))
                    break
    for name in ("jku", "x5u"):
        if name in header:
            url = header[name]
            detail = "%s = %r. A verifier that fetches this URL lets the token author choose the key." % (name, url)
            if isinstance(url, str) and url.lower().startswith("http://"):
                detail += " It is also plain http."
            findings.append(finding("high", "header-" + name, "%s header points to a key URL" % name, detail))
    if "jwk" in header:
        findings.append(finding("high", "header-jwk", "Embedded jwk in the header",
                                "A verifier must never trust a key that arrives inside the token."))
    if "x5c" in header:
        findings.append(finding("medium", "header-x5c", "Embedded certificate chain (x5c)",
                                "The chain must be validated against a trusted root, not accepted as is."))


def check_times(payload, now, findings):
    exp, iat, nbf = payload.get("exp"), payload.get("iat"), payload.get("nbf")
    for name, value in (("exp", exp), ("iat", iat), ("nbf", nbf)):
        if name in payload and not is_number(value):
            findings.append(finding("medium", name + "-invalid", "%s is not a number" % name, "Got %r." % (value,)))
    if "exp" not in payload:
        findings.append(finding("medium", "exp-missing", "No exp claim", "The token never expires."))
    elif is_number(exp):
        if exp < now:
            findings.append(finding("low", "expired", "Token is expired",
                                    "Expired %s ago (%s)." % (fmt_span(now - exp), fmt_time(exp))))
        start = iat if is_number(iat) else now
        lifetime = exp - start
        for limit, severity in LONG_LIFETIMES:
            if lifetime > limit:
                basis = "iat" if is_number(iat) else "now"
                findings.append(finding(severity, "exp-long", "Long lifetime: %s" % fmt_span(lifetime),
                                        "exp is %s after %s (%s)." % (fmt_span(lifetime), basis, fmt_time(exp))))
                break
    if is_number(nbf):
        if nbf > now:
            findings.append(finding("medium", "nbf-future", "nbf is in the future",
                                    "Not valid for another %s (%s)." % (fmt_span(nbf - now), fmt_time(nbf))))
        if is_number(exp) and nbf > exp:
            findings.append(finding("medium", "nbf-after-exp", "nbf is after exp", "The token can never be valid."))
    if is_number(iat) and iat > now + 300:
        findings.append(finding("low", "iat-future", "iat is in the future", "Issued-at is %s ahead." % fmt_span(iat - now)))


def check_registered(payload, findings):
    if "iss" not in payload:
        findings.append(finding("low", "iss-missing", "No iss claim", "The verifier cannot tell who issued the token."))
    if "aud" not in payload:
        findings.append(finding("low", "aud-missing", "No aud claim",
                                "Without an audience, a token for one service may be accepted by another."))


def walk(value, path=""):
    """Yield (path, key, value) for every item in nested dicts and lists."""
    if isinstance(value, dict):
        for key, item in value.items():
            here = "%s.%s" % (path, key) if path else str(key)
            yield here, str(key), item
            for sub in walk(item, here):
                yield sub
    elif isinstance(value, list):
        for index, item in enumerate(value):
            for sub in walk(item, "%s[%d]" % (path, index)):
                yield sub


def check_sensitive_claims(payload, findings):
    seen = set()

    def add(severity, code, title, detail):
        if (code, title) not in seen:
            seen.add((code, title))
            findings.append(finding(severity, code, title, detail))

    for path, key, value in walk(payload):
        if SECRET_KEYS.search(key):
            add("high", "claim-secret", "Claim %r looks like a secret" % path, "Tokens are only encoded, not encrypted. Anyone holding the token can read it.")
        elif TOKEN_KEYS.search(key) and isinstance(value, str) and len(value) >= 20:
            add("medium", "claim-token", "Claim %r looks like a nested token" % path, "Do not carry other credentials inside a token.")
        if PII_HIGH_KEYS.search(key):
            add("medium", "claim-pii", "Claim %r looks like sensitive personal data" % path, "Keep personal data out of tokens.")
        elif PII_LOW_KEYS.search(key):
            add("low", "claim-pii", "Claim %r looks like personal data" % path, "Anyone holding the token can read it.")
        if isinstance(value, str):
            for severity, label, pattern in VALUE_PATTERNS:
                if pattern.search(value):
                    if severity == "low" and PII_LOW_KEYS.search(key):
                        break
                    code = "value-pii" if severity == "low" else "value-secret"
                    add(severity, code, "Claim %r contains %s" % (path, label), "The value matches a known pattern.")
                    break


def check_verify(parsed, secret, findings):
    """Return True/False for HMAC verification, or None when it was not possible."""
    alg = parsed["header"].get("alg")
    if alg not in HMAC_ALGS:
        findings.append(finding("info", "verify-skipped", "Signature not verified",
                                "--verify-secret only supports HS256, HS384 and HS512 (token alg: %r)." % (alg,)))
        return None
    expected = hmac_digest(alg, secret.encode("utf-8"), parsed["signing_input"])
    if hmac.compare_digest(expected, parsed["signature"]):
        findings.append(finding("info", "verify-ok", "Signature is valid", "The %s signature matches the secret you gave." % alg))
        return True
    findings.append(finding("high", "verify-failed", "Signature is NOT valid",
                            "The %s signature does not match the secret you gave." % alg))
    return False


def inspect_token(token, now=None, wordlist=None, verify_secret=None):
    """Decode a token and return a result dict with sorted findings."""
    parsed = parse_token(token)
    now = time.time() if now is None else now
    findings = []
    check_algorithm(parsed["header"], parsed, wordlist, findings)
    check_header(parsed["header"], findings)
    check_times(parsed["payload"], now, findings)
    check_registered(parsed["payload"], findings)
    check_sensitive_claims(parsed["payload"], findings)
    verified = check_verify(parsed, verify_secret, findings) if verify_secret is not None else None
    findings.sort(key=lambda item: SEVERITIES.index(item["severity"]))
    counts = {name: sum(1 for item in findings if item["severity"] == name) for name in SEVERITIES}
    return {
        "header": parsed["header"],
        "payload": parsed["payload"],
        "signature_present": bool(parsed["signature"]),
        "verified": verified,
        "findings": findings,
        "counts": counts,
    }


def exit_code(result):
    return 1 if any(item["severity"] in FAIL_AT for item in result["findings"]) else 0


def load_wordlist(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return [line.rstrip("\r\n") for line in handle if line.strip()]


def time_notes(payload):
    notes = []
    for name in ("iat", "nbf", "exp"):
        if is_number(payload.get(name)):
            notes.append("%s = %s" % (name, fmt_time(payload[name])))
    return notes


def format_report(result):
    lines = ["HEADER", json.dumps(result["header"], indent=2), "", "PAYLOAD", json.dumps(result["payload"], indent=2)]
    notes = time_notes(result["payload"])
    if notes:
        lines.append("  (" + "; ".join(notes) + ")")
    lines.append("")
    lines.append("Signature: %s" % ("present" if result["signature_present"] else "missing"))
    if result["verified"] is not None:
        lines.append("Verified: %s" % ("yes" if result["verified"] else "NO"))
    lines.append("")
    summary = ", ".join("%d %s" % (result["counts"][name], name) for name in SEVERITIES if result["counts"][name])
    lines.append("FINDINGS (%s)" % (summary or "none"))
    for item in result["findings"]:
        lines.append("[%s] %s" % (item["severity"].upper(), item["title"]))
        if item["detail"]:
            lines.append("    " + item["detail"])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Decode a JWT offline and flag common weaknesses.")
    parser.add_argument("token", help="the token, or - to read it from stdin")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--wordlist", metavar="FILE", help="file of candidate HMAC secrets, one per line")
    parser.add_argument("--verify-secret", metavar="SECRET", help="check an HS256/HS384/HS512 signature with this secret")
    parser.add_argument("--now", type=float, metavar="EPOCH", help="treat this Unix time as now (for repeatable runs)")
    parser.add_argument("--version", action="version", version="jwtinspect " + VERSION)
    args = parser.parse_args(argv)

    # Read one character past the limit so an oversized stdin is refused without loading all of it.
    token = sys.stdin.read(MAX_TOKEN_CHARS + 1000) if args.token == "-" else args.token
    wordlist = None
    if args.wordlist:
        try:
            wordlist = load_wordlist(args.wordlist)
        except OSError as exc:
            print("error: cannot read wordlist: %s" % exc, file=sys.stderr)
            return 2
    try:
        result = inspect_token(token, now=args.now, wordlist=wordlist, verify_secret=args.verify_secret)
    except TokenError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    out = json.dumps(result, indent=2) if args.json else format_report(result)
    try:
        sys.stdout.write(out + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader (head, less) went away. Stop quietly and keep Python from complaining at exit.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
    return exit_code(result)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
