"""Teste toutes les routes d'une instance. Usage : python scripts/smoke_test.py https://mon-app.vercel.app
Crée un compte de test (et un contrôle + un dossier factices) dans la base visée."""
import json, sys, time, urllib.request, urllib.error

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")

def call(path, expected, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token: headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, json.dumps(body).encode() if body is not None else None, headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r: status, raw = r.status, r.read()
    except urllib.error.HTTPError as e: status, raw = e.code, e.read()
    ok = status == expected
    print("OK  " if ok else "FAIL", "POST" if body is not None else "GET ", path, status)
    if not ok: sys.exit(raw.decode(errors="replace")[:500])
    return json.loads(raw)

call("/api/health", 200)
creds = {"email": f"smoke{int(time.time())}@example.com", "password": "Test-password-123"}
call("/api/auth/register", 200, creds)
call("/api/auth/register", 409, creds)
call("/api/auth/login", 401, {**creds, "password": "mauvais-mot-de-passe"})
t = call("/api/auth/login", 200, creds)["access_token"]
call("/api/me", 401)
call("/api/me", 401, token=t + "x")
call("/api/me", 200, token=t)
call("/api/checks", 422, {"phone": "12345678"}, t)
call("/api/checks", 200, {"phone": "+237 600 000 000"}, t)
assert len(call("/api/checks", 200, token=t)) == 1
report = {"phone": "+237600000000", "reason": "spam", "details": "test"}
call("/api/reports", 400, report, t)
call("/api/reports", 200, {**report, "confirmed": True}, t)
assert len(call("/api/reports", 200, token=t)) == 1
print("Toutes les routes répondent comme attendu.")
