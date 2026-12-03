# server.py - accounts + message relay. It never receives a private key or
# readable message. Passwords are decrypted only for authentication and not stored.
#   python server.py                 HTTPS (normal)
#   python server.py --insecure      HTTP, to show what the inner layer still protects
#   python server.py show            what the server database contains
import datetime, hashlib, ipaddress, json, re, secrets, sqlite3, ssl, sys, time
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from crypto_utils import aes_gcm_decrypt, argon2id, b64, cmac, cmac_ok, unb64

HOST, PORT = "0.0.0.0", 8443          # LAN lab: Expo Go and BlueStacks
BASE = Path(__file__).parent
DATA = BASE / "data"
INSECURE = "--insecure" in sys.argv
DB = DATA / ("insecure.db" if INSECURE else "chat.db")
WINDOW = 60                             # seconds a request stays valid
SESSION_SECONDS = 3600
PASSWORD_KDF_ITERATIONS = 210_000
STATIC = {"/": ("index.html", "text/html"),
          "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css")}
MESSAGE_FIELDS = ("to", "counter", "bits", "keyTo", "keyFrom", "iv",
                  "ciphertext", "mac", "signature")
sessions = {}       # session id -> (username, CMAC key, expiry)
used = {}           # one-time values already seen (anti-replay)
lock = threading.Lock()
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None)
failures = {}       # username -> recent failed logins


# ---------- Database ----------
def query(sql, args=()):
    with closing(sqlite3.connect(DB, timeout=10)) as db, db:
        return db.execute(sql, args).fetchall()

def init_db():
    DATA.mkdir(exist_ok=True)
    query("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, "
          "hash BLOB, enc_key TEXT, sig_key TEXT, tag BLOB)")
    query("CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, "
          "sender TEXT, recipient TEXT, body TEXT)")
    tables = {row[0] for row in query(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    missing = {"users", "messages"} - tables
    if missing:
        raise RuntimeError(f"database schema is incomplete at {DB.resolve()}: {sorted(missing)}")
    print(f"[server] database ready: {DB.resolve()}")

def secret_file(name, create):
    path = DATA / name
    if not path.exists():
        path.write_bytes(create())
    return path.read_bytes()

def envelope_key():
    """RSA key of the server: protects login data in addition to HTTPS."""
    pem = secret_file("envelope.pem", lambda: rsa.generate_private_key(
        public_exponent=65537, key_size=3072).private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    return ser.load_pem_private_key(pem, password=None)

def account_tag(name, salt, password_hash, enc_key, sig_key) -> bytes:
    """CMAC over the whole account: detects changes made in the database."""
    record = json.dumps([name, b64(salt), b64(password_hash), enc_key, sig_key])
    key = secret_file("database_cmac.key", lambda: secrets.token_bytes(32))
    return cmac(key, record.encode())

def read_account(name):
    rows = query("SELECT salt, hash, enc_key, sig_key, tag FROM users WHERE name=?", (name,))
    if not rows:
        return None
    salt, password_hash, enc_key, sig_key, tag = rows[0]
    if account_tag(name, salt, password_hash, enc_key, sig_key) != tag:
        print(f"[server] ALERT: account '{name}' was modified in the database!")
        raise ApiError(409, f"SECURITY ALERT: the account of {name} was tampered with")
    return salt, password_hash, enc_key, sig_key


# ---------- API ----------
class ApiError(Exception):
    def __init__(self, status, text):
        self.status, self.text = status, text

def text_field(data, name, maximum=4000):
    value = data.get(name)
    if not isinstance(value, str) or not 0 < len(value) <= maximum:
        raise ApiError(400, f"invalid field: {name}")
    return value

def password_proof(data, name):
    if "password" not in data:
        return unb64(text_field(data, "proof", 128))

    password = text_field(data, "password")
    del data["password"]
    password_bytes = bytearray(password.encode("utf-8"))
    del password
    salt = f"securechat:{name.lower()}".encode("utf-8")
    started = time.perf_counter()
    try:
        return hashlib.pbkdf2_hmac(
            "sha512", password_bytes, salt, PASSWORD_KDF_ITERATIONS, dklen=64)
    finally:
        password_bytes[:] = b"\0" * len(password_bytes)
        print(f"[server] PBKDF2-HMAC-SHA512: {(time.perf_counter() - started) * 1000:.1f} ms")

def once(value, stamp):
    """Accept a request only if it is recent and never seen before."""
    now = time.time()
    if abs(now - stamp / 1000) > WINDOW:
        raise ApiError(401, "expired request")
    with lock:
        for old in [k for k, t in used.items() if now - t > 2 * WINDOW]:
            del used[old]
        if value in used:
            raise ApiError(401, "replayed request")
        used[value] = now

def open_envelope(action, box):
    """RSA-OAEP unwraps keys; CMAC and AES-GCM authenticate the envelope."""
    parts = [text_field(box, f, 8000) for f in ("keys", "iv", "ciphertext")]
    keys = envelope_key().decrypt(unb64(parts[0]), OAEP)
    if len(keys) != 64:
        raise ApiError(400, "bad envelope")
    if not cmac_ok(keys[32:], "|".join([action, *parts]).encode(),
                   unb64(text_field(box, "mac"))):
        raise ApiError(400, "invalid CMAC: data was modified")
    aad = "|".join([action, parts[0], parts[1]]).encode()
    try:
        clear = aes_gcm_decrypt(keys[:32], unb64(parts[1]), unb64(parts[2]), aad)
    except InvalidTag as exc:
        raise ApiError(400, "invalid AES-GCM tag") from exc
    data = json.loads(clear)
    once(parts[2], int(data["time"]))
    return data

def new_session(name, mac_key):
    sid = secrets.token_urlsafe(18)
    sessions[sid] = (name, mac_key, time.time() + SESSION_SECONDS)
    return {"session": sid, "username": name}

def register(data):
    name = text_field(data, "username", 20).lower()
    if not re.fullmatch(r"[a-z0-9_]{3,20}", name):
        raise ApiError(400, "username: 3-20 letters, digits or _")
    proof = password_proof(data, name)
    salt = secrets.token_bytes(16)
    password_hash = argon2id(proof, salt)
    enc_key, sig_key = text_field(data, "encKey"), text_field(data, "sigKey")
    try:
        query("INSERT INTO users VALUES (?,?,?,?,?,?)",
              (name, salt, password_hash, enc_key, sig_key,
               account_tag(name, salt, password_hash, enc_key, sig_key)))
    except sqlite3.IntegrityError:
        raise ApiError(409, "this username already exists")
    print(f"[server] new account: {name} (CMAC verified)")
    return new_session(name, unb64(text_field(data, "sessionKey", 64)))

def login(data):
    name = text_field(data, "username", 20).lower()
    recent = [t for t in failures.get(name, []) if time.time() - t < 60]
    if len(recent) >= 5:
        raise ApiError(429, "too many attempts, wait one minute")
    proof = password_proof(data, name)
    account = read_account(name)
    salt, expected = account[:2] if account else (b"0" * 16, b"")
    if not secrets.compare_digest(argon2id(proof, salt), expected):
        failures[name] = recent + [time.time()]
        raise ApiError(401, "wrong username or password")
    return new_session(name, unb64(text_field(data, "sessionKey", 64)))

def send(user, data):
    message = {f: text_field(data, f, 8000) for f in MESSAGE_FIELDS}
    if not query("SELECT 1 FROM users WHERE name=?", (message["to"],)):
        raise ApiError(404, "unknown recipient")
    message["from"] = user
    query("INSERT INTO messages(sender, recipient, body) VALUES (?,?,?)",
          (user, message["to"], json.dumps(message)))
    print(f"[server] {user} -> {message['to']}: {message['ciphertext'][:40]}... (unreadable)")
    return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, kind="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        for k, v in {"Content-Type": f"{kind}; charset=utf-8",
                     "Content-Length": str(len(body)), "Cache-Control": "no-store",
                     "Content-Security-Policy": "default-src 'self'",
                     "X-Content-Type-Options": "nosniff"}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def user(self, body=b""):
        """Each request carries a CMAC. The session key never travels in clear."""
        try:
            sid, stamp, nonce, tag = self.headers.get("X-Auth", "").split("|")
            name, key, expiry = sessions[sid]
            signed = "|".join([self.command, self.path, stamp, nonce,
                               b64(hashlib.sha512(body).digest())])
            valid = time.time() < expiry and cmac_ok(key, signed.encode(), unb64(tag))
            if valid:
                once(f"{sid}|{nonce}", int(stamp))
        except (KeyError, ValueError):
            valid = False
        if not valid:
            raise ApiError(401, "request refused (bad CMAC or session): log in again")
        return name

    def do_GET(self):
        url = urlparse(self.path)
        args = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if url.path in STATIC:
                file, kind = STATIC[url.path]
                return self.reply(200, (BASE / "static" / file).read_bytes(), kind)
            if url.path == "/api/server-key":
                public = envelope_key().public_key().public_bytes(
                    ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
                return self.reply(200, {"key": b64(public)})
            me = self.user()
            if url.path == "/api/users":
                return self.reply(200, [r[0] for r in query(
                    "SELECT name FROM users WHERE name<>? ORDER BY name", (me,))])
            if url.path == "/api/keys":
                account = read_account(args.get("user", ""))
                if not account:
                    raise ApiError(404, "unknown user")
                return self.reply(200, {"encKey": account[2], "sigKey": account[3]})
            if url.path == "/api/messages":
                other, after = args.get("with", ""), int(args.get("after", "0"))
                rows = query(
                    "SELECT id, body FROM messages WHERE id>? AND ((sender=? AND recipient=?) "
                    "OR (sender=? AND recipient=?)) ORDER BY id", (after, me, other, other, me))
                return self.reply(200, [{"id": i, **json.loads(b)} for i, b in rows])
            raise ApiError(404, "not found")
        except ApiError as e:
            self.reply(e.status, {"error": e.text})
        except sqlite3.Error as e:
            print(f"[server] database error on GET: {e}")
            self.reply(500, {"error": "database error; check the server database path and schema"})
        except (ValueError, KeyError, TypeError):
            self.reply(400, {"error": "bad request"})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 64_000:
                raise ApiError(400, "bad size")
            body = self.rfile.read(size)
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ApiError(400, "bad request")
            if self.path == "/api/register":
                result = register(open_envelope("register", data))
            elif self.path == "/api/login":
                result = login(open_envelope("login", data))
            elif self.path == "/api/send":
                result = send(self.user(body), data)
            else:
                raise ApiError(404, "not found")
            self.reply(200, result)
        except ApiError as e:
            self.reply(e.status, {"error": e.text})
        except sqlite3.Error as e:
            print(f"[server] database error on POST: {e}")
            self.reply(500, {"error": "database error; check the server database path and schema"})
        except (ValueError, KeyError, TypeError):
            self.reply(400, {"error": "bad request"})


# ---------- HTTPS ----------
def make_certificate():
    """Self-signed certificate for the local lab."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    cert_file, key_file = DATA / "cert.pem", DATA / "key.pem"
    new_key = not key_file.exists()
    if new_key:
        key = ec.generate_private_key(ec.SECP256R1())
        key_file.write_bytes(key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    else:
        key = ser.load_pem_private_key(key_file.read_bytes(), password=None)
    if new_key or not cert_file.exists():
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                .sign(key, hashes.SHA256()))
        cert_file.write_bytes(cert.public_bytes(ser.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = sys.platform != "win32"
    tls = None

    def finish_request(self, request, address):
        request.settimeout(10)
        try:
            if self.tls:      # handshake happens in this client's own thread
                with self.tls.wrap_socket(request, server_side=True) as secure:
                    self.RequestHandlerClass(secure, address, self)
            else:
                self.RequestHandlerClass(request, address, self)
        except (OSError, ssl.SSLError):
            pass              # closed tab, refused certificate...


# ---------- Tools for the demonstration ----------
def show():
    print("USERS (no stored password, no private key)")
    for name, h in query("SELECT name, hash FROM users"):
        print(f"  {name:<12} password hash: {h.hex()[:48]}...")
    print("MESSAGES (encrypted)")
    for i, body in query("SELECT id, body FROM messages"):
        m = json.loads(body)
        print(f"  #{i} {m['from']} -> {m['to']}: {m['ciphertext'][:48]}...")

if __name__ == "__main__":
    init_db()
    command = next((a for a in sys.argv[1:] if a != "--insecure"), None)
    if command == "show":
        show()
    elif command:
        print("Usage: python server.py [--insecure] [show]")
    else:
        public = envelope_key().public_key().public_bytes(
            ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        print(f"[server] envelope key SHA-256: {hashlib.sha256(public).hexdigest()}")
        account_tag("", b"", b"", "", "")            # creates the keys once
        server = Server((HOST, PORT), Handler)
        if not INSECURE:
            server.tls = make_certificate()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        scheme = "http" if INSECURE else "https"
        print(f"Server running ({scheme.upper()}). Start eve.py, then open "
              f"{scheme}://127.0.0.1:9443   (Ctrl+C to stop)")
        try:
            while True:
                time.sleep(0.3)
        except KeyboardInterrupt:
            print("\nStopped.")
