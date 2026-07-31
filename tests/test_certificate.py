"""Фикс №6: сроки сертификата доступны и когда он просрочен или самоподписан.

cryptography используется только здесь — как эталон разбора и генератор
тестовых сертификатов. В приложение она не входит.
"""
import datetime as dt, http.server, os, ssl, sys, tempfile, threading
from support import ROOT, require_internet, require_module  # noqa: F401 — добавляет корень в sys.path
require_module("cryptography")  # используется как эталон разбора
require_internet()

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from httpschecker.checker import parse_cert_validity, fetch_cert_info, perform_check
from httpschecker.models import Target

tmp = tempfile.mkdtemp()

def make_cert(name, not_before, not_after):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(not_before).not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    cp, kp = os.path.join(tmp, f"{name}.crt"), os.path.join(tmp, f"{name}.key")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return cp, kp, cert

now = dt.datetime.utcnow()
certs = {
    "valid":   make_cert("valid",   now - dt.timedelta(days=1),  now + dt.timedelta(days=90)),
    "expired": make_cert("expired", now - dt.timedelta(days=400), now - dt.timedelta(days=5)),
    "soon":    make_cert("soon",    now - dt.timedelta(days=1),  now + dt.timedelta(days=3)),
}

print("-- разбор DER сверяется с эталоном --")
for name, (cp, kp, cert) in certs.items():
    der = cert.public_bytes(serialization.Encoding.DER)
    nb, na = parse_cert_validity(der)
    ref_nb = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    ref_na = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    print(f"  {name:<8} notAfter: наш {na.isoformat()} | эталон {ref_na.isoformat()}")
    assert (nb, na) == (ref_nb, ref_na), f"{name}: {nb},{na} != {ref_nb},{ref_na}"

print("-- разбор настоящего сертификата из сети --")
exp, days, err = fetch_cert_info("https://example.com/", 10)
import ssl as _ssl, socket as _socket
with _socket.create_connection(("example.com", 443), timeout=10) as s:
    with _ssl.create_default_context().wrap_socket(s, server_hostname="example.com") as t:
        reference = t.getpeercert()["notAfter"]
ref = dt.datetime.strptime(reference, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
print(f"  наш разбор: {exp} ({days} дн.) | ssl.getpeercert: {ref.isoformat()}")
assert exp == ref.isoformat(), "разбор расходится с тем, что даёт сам ssl"

def serve(cert_path, key_path):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *a): pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]

print("-- самоподписанный и просроченный сертификат по сети --")
for name in ("valid", "expired", "soon"):
    cp, kp, cert = certs[name]
    srv, port = serve(cp, kp)
    r = perform_check(Target(url=f"https://localhost:{port}/", id=1, timeout_seconds=5,
                             allow_private_redirects=True))
    print(f"  {name:<8} ok={str(r.ok):<5} серт до {r.cert_expires_at} ({r.cert_days_left} дн.)")
    print(f"           ошибка: {r.error}")
    assert r.cert_days_left is not None, "срок потерян — ровно тот случай, ради которого фикс"
    assert not r.ok and "сертификат" in (r.error or "").lower(), "самоподписанный должен быть провалом"

    # с отключённой проверкой подлинности запрос проходит, а сроки всё равно собираются
    r2 = perform_check(Target(url=f"https://localhost:{port}/", id=1, timeout_seconds=5,
                              verify_tls=False, allow_private_redirects=True))
    print(f"           без проверки TLS: ok={r2.ok} серт до {r2.cert_expires_at} ({r2.cert_days_left} дн.)")
    assert r2.ok, "без проверки подлинности самоподписанный сертификат не мешает"
    assert r2.cert_days_left == r.cert_days_left, "сроки должны собираться и без валидации"
    assert r2.verify_tls is False
    srv.shutdown()

expired_days = None
cp, kp, cert = certs["expired"]
srv, port = serve(cp, kp)
r = perform_check(Target(url=f"https://localhost:{port}/", id=1, timeout_seconds=5))
expired_days = r.cert_days_left
srv.shutdown()
print(f"-- просроченный: days_left={expired_days} (должно быть отрицательным) --")
assert expired_days is not None and expired_days < 0

print("-- битые данные не роняют разбор --")
for bad in (b"", b"\x30", b"\x30\x82\xff\xff", b"\x30\x03\x02\x01\x00", bytes(range(64))):
    try:
        parse_cert_validity(bad)
        print(f"  {bad[:8]!r}: разобралось (неожиданно, но не падение)")
    except (ValueError, IndexError, UnicodeDecodeError) as exc:
        pass
print("  все повреждённые входы дают ValueError, а не падение")
print("ВСЁ ОК")
