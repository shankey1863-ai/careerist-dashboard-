"""Careerist Company Dashboard - server with JWT sign-in / sign-up.

- Sign up: anyone can create an account; it stays "pending" until an admin approves it.
  The email in ADMIN_EMAIL is approved as admin automatically (so nobody else can take over first).
- Sign in: returns a JWT (HS256, signed with JWT_SECRET) in an HttpOnly cookie, valid for 7 days.
  Each request re-checks the user in the database, so removing/blocking someone or resetting a
  password takes effect immediately.
- Data: the dashboard state (one JSON document) is stored in Supabase; only this server reads it.

Environment: SUPABASE_URL, SUPABASE_SECRET_KEY, JWT_SECRET, ADMIN_EMAIL.
"""
import base64, hashlib, hmac, json, os, re, secrets, time, urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler


def _load_env():
    p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), ".env")
    if os.path.exists(p) and not os.environ.get("VERCEL"):
        for line in open(p, encoding="utf-8-sig"):
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                os.environ.setdefault(k, v)


_load_env()
URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
KEY = os.environ.get("SUPABASE_SECRET_KEY", "")
JWT_SECRET = os.environ.get("JWT_SECRET", "").encode()
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
COOKIE = "cd_jwt"
TTL = 7 * 86400
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ROLES = {"admin", "lead", "jss", "applications", "sales", "digital", "member"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")


class ApiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


# ---------- database (Supabase REST, server-side only) ----------
def rest(method, path, body=None, prefer=None):
    h = {"apikey": KEY, "Authorization": "Bearer " + KEY, "Content-Type": "application/json"}
    if prefer:
        h["Prefer"] = prefer
    req = urllib.request.Request(f"{URL}/rest/v1/{path}", method=method, headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "ignore")[:200]
        if e.code == 409 or '"23505"' in detail:
            raise ApiError(409, "That already exists.")
        raise ApiError(502, "Database error.")


def q(v):
    return urllib.parse.quote(str(v), safe="")


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def get_user(email):
    rows = rest("GET", f"users?email=eq.{q(email)}&select=email,name,role,status,pw_hash,person")
    return rows[0] if rows else None


# ---------- passwords ----------
def hash_pw(pw):
    salt, n = secrets.token_hex(16), 200_000
    return f"pbkdf2_sha256${n}${salt}${hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), n).hex()}"


def check_pw(pw, stored):
    try:
        _, n, salt, h = (stored or "").split("$")
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), int(n)).hex(), h)
    except ValueError:
        return False


def check_new_pw(pw):
    if not isinstance(pw, str) or len(pw) < 8:
        raise ApiError(400, "Password must be at least 8 characters.")


def pw_version(stored):  # changes whenever the password changes -> older tokens stop working
    return hmac.new(JWT_SECRET, (stored or "").encode(), hashlib.sha256).hexdigest()[:16]


# ---------- JWT (HS256) ----------
def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_encode(claims):
    head = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = b64u(hmac.new(JWT_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def jwt_decode(token):
    try:
        head, body, sig = token.split(".")
        if json.loads(b64u_dec(head)).get("alg") != "HS256":
            return None
        good = b64u(hmac.new(JWT_SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(good, sig):
            return None
        claims = json.loads(b64u_dec(body))
        if claims.get("exp", 0) < time.time():
            return None
        return claims
    except Exception:
        return None


def issue_token(user):
    t = int(time.time())
    return jwt_encode({"sub": user["email"], "name": user.get("name") or "", "role": user["role"],
                       "pv": pw_version(user["pw_hash"]), "iat": t, "exp": t + TTL})


def public(u):
    return {"email": u["email"], "name": u.get("name") or "", "role": u["role"], "status": u["status"],
            "person": u.get("person") or ""}


# ---------- request handler ----------
class handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def route_path(self):
        u = urllib.parse.urlparse(self.path)
        p = urllib.parse.parse_qs(u.query).get("__p", [None])[0]
        return "/api/" + p.strip("/") if p is not None else u.path.rstrip("/")

    def send_json(self, code, obj, token=None):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        if token is not None:
            secure = "; Secure" if os.environ.get("VERCEL") else ""
            self.send_header("Set-Cookie", f"{COOKIE}={token}; Path=/; Max-Age={TTL if token else 0}; HttpOnly; SameSite=Lax{secure}")
        self.end_headers()
        self.wfile.write(raw)

    def token(self):
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer "):
            return auth[7:]
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE and v:
                return v
        return None

    def current_user(self):
        t = self.token()
        claims = jwt_decode(t) if t else None
        if not claims:
            return None
        u = get_user(claims["sub"])
        if not u or u["status"] != "approved" or pw_version(u["pw_hash"]) != claims.get("pv"):
            return None
        return u

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 4_200_000:
            raise ApiError(413, "Too much data at once.")
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise ApiError(400, "Bad request.")

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        origin = self.headers.get("Origin")
        if origin and urllib.parse.urlparse(origin).netloc != self.headers.get("Host"):
            return self.send_json(403, {"error": "Blocked."})
        self.route("POST")

    def route(self, method):
        try:
            if not URL or not KEY or len(JWT_SECRET) < 32:
                raise ApiError(500, "Server is not configured.")
            p = self.route_path()
            if method == "POST" and p == "/api/signup":
                return self.signup(self.body())
            if method == "POST" and p == "/api/login":
                return self.login(self.body())
            if method == "POST" and p == "/api/logout":
                return self.send_json(200, {"ok": True}, token="")
            me = self.current_user()
            if not me:
                raise ApiError(401, "Please sign in.")
            if method == "GET" and p == "/api/me":
                return self.send_json(200, public(me))
            if method == "GET" and p == "/api/version":
                st = rest("GET", "state?id=eq.main&select=version")
                le = rest("GET", "entries?select=updated_at&order=updated_at.desc&limit=1")
                return self.send_json(200, {"v": st[0]["version"] if st else 0, "e": le[0]["updated_at"] if le else ""})
            if p.startswith("/api/files"):
                return self.files(method, p, me)
            if p.startswith("/api/snaps"):
                return self.snaps(method, p, me)
            if method == "GET" and p == "/api/state":
                rows = rest("GET", "state?id=eq.main&select=data,version")
                return self.send_json(200, rows[0] if rows else {"data": None, "version": 0})
            if method == "POST" and p == "/api/state":
                return self.save_state(self.body(), me)
            if method == "POST" and p == "/api/password":
                b = self.body()
                if not check_pw(str(b.get("current", "")), me["pw_hash"]):
                    raise ApiError(400, "Your current password is wrong.")
                check_new_pw(b.get("new"))
                me["pw_hash"] = hash_pw(b["new"])
                rest("PATCH", f"users?email=eq.{q(me['email'])}", {"pw_hash": me["pw_hash"], "updated_at": now()})
                return self.send_json(200, {"ok": True}, token=issue_token(me))
            if p.startswith("/api/entries"):
                return self.entries(method, p, me)
            if p.startswith("/api/users"):
                if me["role"] != "admin":
                    raise ApiError(403, "Only an admin can do this.")
                return self.users(method, p, me)
            raise ApiError(404, "Not found.")
        except ApiError as e:
            self.send_json(e.code, {"error": e.msg})
        except Exception as e:
            self.send_json(500, {"error": "Something went wrong (" + type(e).__name__ + ")."})

    def signup(self, b):
        email = str(b.get("email", "")).strip().lower()
        name = str(b.get("name", "")).strip()[:80]
        if not name:
            raise ApiError(400, "Enter your name.")
        if not EMAIL_RE.match(email) or len(email) > 200:
            raise ApiError(400, "Enter a valid email.")
        check_new_pw(b.get("password"))
        if get_user(email):
            time.sleep(1)
            raise ApiError(409, "An account with this email already exists. Sign in instead.")
        is_admin = bool(ADMIN_EMAIL) and email == ADMIN_EMAIL
        u = {"email": email, "name": name, "pw_hash": hash_pw(b["password"]),
             "role": "admin" if is_admin else "member", "status": "approved" if is_admin else "pending"}
        rest("POST", "users", u, prefer="return=minimal")
        if is_admin:
            return self.send_json(200, {"ok": True, "user": public(u)}, token=issue_token(u))
        return self.send_json(202, {"ok": True, "pending": True,
                                    "message": "Account created. An admin needs to approve it before you can sign in."})

    def login(self, b):
        email = str(b.get("email", "")).strip().lower()
        u = get_user(email) if email else None
        if not u or not check_pw(str(b.get("password", "")), u["pw_hash"]):
            time.sleep(1.2)
            raise ApiError(401, "Wrong email or password.")
        if u["status"] == "pending":
            raise ApiError(403, "Your account is waiting for admin approval.")
        if u["status"] != "approved":
            raise ApiError(403, "Your account has been blocked. Contact the admin.")
        return self.send_json(200, {"ok": True, "user": public(u)}, token=issue_token(u))

    def save_state(self, b, me):
        data, ver = b.get("data"), b.get("version")
        if not isinstance(data, dict) or not isinstance(ver, int):
            raise ApiError(400, "Bad data.")
        for k in ("leads", "members", "clients", "partners"):
            if k in data and not isinstance(data[k], list):
                raise ApiError(400, "Bad data.")
        row = {"data": data, "version": ver + 1, "updated_at": now(), "updated_by": me["email"]}
        if ver == 0:
            try:
                rest("POST", "state", dict(row, id="main"), prefer="return=minimal")
            except ApiError as e:
                if e.code == 409:
                    raise ApiError(409, "Someone else saved changes just now. Loading the latest version.")
                raise
        else:
            done = rest("PATCH", f"state?id=eq.main&version=eq.{ver}", row, prefer="return=representation")
            if not done:
                raise ApiError(409, "Someone else saved changes just now. Loading the latest version.")
        return self.send_json(200, {"ok": True, "version": ver + 1})

    def users(self, method, p, me):
        if method == "GET" and p == "/api/users":
            rows = rest("GET", "users?select=email,name,role,status,person,created_at&order=status.desc,created_at.asc")
            return self.send_json(200, {"users": rows})
        if method != "POST":
            raise ApiError(404, "Not found.")
        b = self.body()
        email = str(b.get("email", "")).strip().lower()
        u = get_user(email)
        if not u:
            raise ApiError(404, "No such user.")
        if email == me["email"]:
            raise ApiError(400, "You can't change your own account here.")
        if p == "/api/users/approve":
            rest("PATCH", f"users?email=eq.{q(email)}", {"status": "approved", "updated_at": now()})
        elif p == "/api/users/block":
            rest("PATCH", f"users?email=eq.{q(email)}", {"status": "blocked", "updated_at": now()})
        elif p == "/api/users/role":
            if b.get("role") not in ROLES:
                raise ApiError(400, "Unknown role.")
            rest("PATCH", f"users?email=eq.{q(email)}", {"role": b["role"], "updated_at": now()})
        elif p == "/api/users/person":
            person = str(b.get("person") or "")
            if person and not re.match(r"^(lead|member):.{1,64}$", person):
                raise ApiError(400, "Bad link.")
            rest("PATCH", f"users?email=eq.{q(email)}", {"person": person or None, "updated_at": now()})
        elif p == "/api/users/password":
            check_new_pw(b.get("password"))
            rest("PATCH", f"users?email=eq.{q(email)}", {"pw_hash": hash_pw(b["password"]), "updated_at": now()})
        elif p == "/api/users/delete":
            rest("DELETE", f"users?email=eq.{q(email)}", prefer="return=minimal")
        else:
            raise ApiError(404, "Not found.")
        return self.send_json(200, {"ok": True})

    # ---------- JSS calendar entries (visibility enforced here) ----------
    def scope(self, me):
        """Every approved team member sees and edits all entries (owner's decision, 2026-12-15).
        The narrower lead/member scopes below are kept but no longer reached."""
        if me["status"] == "approved":
            return "all", None
        person = me.get("person") or ""
        kind, _, val = person.partition(":")
        if kind == "lead" and me["role"] == "lead":
            return "lead", val
        if kind == "member":
            return "member", val
        return "none", None

    def allowed(self, sc, member, lead):
        kind, val = sc
        return kind == "all" or (kind == "lead" and lead == val) or (kind == "member" and member == val)

    def entries(self, method, p, me):
        sc = self.scope(me)
        if method == "GET" and p == "/api/entries":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            month, d1, d2 = qs.get("month", [""])[0], qs.get("from", [""])[0], qs.get("to", [""])[0]
            if MONTH_RE.match(month):
                y, m = int(month[:4]), int(month[5:])
                d1, nxt = f"{month}-01", f"{y + (m == 12)}-{(m % 12) + 1:02d}-01"
            elif DATE_RE.match(d1) and DATE_RE.match(d2):
                nxt = None
            else:
                raise ApiError(400, "Bad date range.")
            rng = f"&date=gte.{d1}&date=lt.{nxt}" if nxt else f"&date=gte.{d1}&date=lte.{d2}"
            flt = {"all": "", "lead": f"&lead=eq.{q(sc[1])}", "member": f"&member=eq.{q(sc[1])}"}.get(sc[0])
            rows = [] if flt is None else rest("GET", f"entries?select=id,date,member,lead,client,data{rng}{flt}&order=date,updated_at&limit=20000")
            last = {}
            for r in rest("GET", "entries?select=client,date&client=not.is.null&order=date.desc&limit=20000") or []:
                last.setdefault(r["client"], r["date"])
            return self.send_json(200, {"entries": [dict(r["data"], id=r["id"], date=r["date"], member=r["member"], lead=r["lead"], client=r["client"]) for r in rows],
                                        "last": last, "scope": sc[0]})
        if method != "POST":
            raise ApiError(404, "Not found.")
        b = self.body()
        if p == "/api/entries/delete":
            rows = rest("GET", f"entries?id=eq.{q(b.get('id', ''))}&select=member,lead")
            if not rows:
                raise ApiError(404, "Entry not found.")
            if not self.allowed(sc, rows[0]["member"], rows[0]["lead"]):
                raise ApiError(403, "You can't delete this entry.")
            rest("DELETE", f"entries?id=eq.{q(b['id'])}", prefer="return=minimal")
            return self.send_json(200, {"ok": True})
        if p != "/api/entries":
            raise ApiError(404, "Not found.")
        date, member, client = str(b.get("date", "")), str(b.get("member", "")), str(b.get("client") or "")
        if not DATE_RE.match(date):
            raise ApiError(400, "Pick a date.")
        st = rest("GET", "state?id=eq.main&select=data")
        people = {m.get("id"): m for m in ((st[0]["data"].get("members") if st else None) or [])}
        if member not in people:
            raise ApiError(400, "Pick a JSS.")
        lead = people[member].get("lead") or ""
        if not self.allowed(sc, member, lead):
            raise ApiError(403, "You can only add entries for yourself (or your team, if you're a lead).")
        nums = {}
        for k in ("apps", "li", "calls"):
            try:
                v = int(b.get(k) or 0)
            except (TypeError, ValueError):
                raise ApiError(400, "Numbers only, please.")
            if not 0 <= v <= 10000:
                raise ApiError(400, "Numbers must be between 0 and 10000.")
            nums[k] = v
        data = dict(nums, notes=str(b.get("notes") or "")[:2000], cand=str(b.get("cand") or "")[:200])
        row = {"date": date, "member": member, "lead": lead, "client": client[:64] or None, "data": data,
               "created_by": me["email"], "updated_at": now()}
        eid = str(b.get("id") or "")
        if eid:
            old = rest("GET", f"entries?id=eq.{q(eid)}&select=member,lead")
            if not old:
                raise ApiError(404, "Entry not found.")
            if not self.allowed(sc, old[0]["member"], old[0]["lead"]):
                raise ApiError(403, "You can't change this entry.")
            rest("PATCH", f"entries?id=eq.{q(eid)}", row, prefer="return=minimal")
        else:
            eid = secrets.token_hex(8)
            rest("POST", "entries", dict(row, id=eid), prefer="return=minimal")
        return self.send_json(200, {"ok": True, "id": eid})

    # ---------- resume PDFs (private Supabase Storage bucket "resumes") ----------
    def files(self, method, p, me):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        path_ok = lambda s: bool(re.match(r"^[A-Za-z0-9_-]{1,64}/[1-3]-[a-f0-9]{16}\.pdf$", s or ""))
        if method == "GET" and p == "/api/files/get":
            path = qs.get("f", [""])[0]  # not "path": Vercel's rewrite uses that name for its own route parameter
            if not path_ok(path):
                raise ApiError(400, "Bad file.")
            raw = storage("GET", path)
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", "inline")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if method == "POST" and p == "/api/files":
            client, slot, old = qs.get("client", [""])[0], qs.get("slot", [""])[0], qs.get("old", [""])[0]
            if not re.match(r"^[A-Za-z0-9_-]{1,64}$", client) or slot not in ("1", "2", "3"):
                raise ApiError(400, "Bad upload.")
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4_000_000:
                raise ApiError(413, "PDF is too big (max 4 MB).")
            raw = self.rfile.read(n)
            if not raw.startswith(b"%PDF"):
                raise ApiError(400, "Please upload a PDF file.")
            path = f"{client}/{slot}-{secrets.token_hex(8)}.pdf"
            storage("POST", path, raw, "application/pdf")
            if path_ok(old) and old.startswith(client + "/"):
                try:
                    storage("DELETE", old)
                except ApiError:
                    pass
            return self.send_json(200, {"ok": True, "path": path, "size": n})
        if method == "POST" and p == "/api/files/delete":
            path = str(self.body().get("path", ""))
            if not path_ok(path):
                raise ApiError(400, "Bad file.")
            storage("DELETE", path)
            return self.send_json(200, {"ok": True})
        raise ApiError(404, "Not found.")

    # ---------- interview / assessment screenshots (private bucket "snapshots") ----------
    def snaps(self, method, p, me):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        types = {"jpg": "image/jpeg", "png": "image/png", "webp": "image/webp"}
        path_ok = lambda s: bool(re.match(r"^[A-Za-z0-9_-]{1,64}/[a-f0-9]{16}\.(jpg|png|webp)$", s or ""))
        if method == "GET" and p == "/api/snaps/get":
            path = qs.get("f", [""])[0]
            if not path_ok(path):
                raise ApiError(400, "Bad file.")
            raw = storage("GET", path, bucket="snapshots")
            self.send_response(200)
            self.send_header("Content-Type", types[path.rsplit(".", 1)[1]])
            self.send_header("Content-Disposition", "inline")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if method == "POST" and p == "/api/snaps":
            client = qs.get("client", [""])[0]
            if not re.match(r"^[A-Za-z0-9_-]{1,64}$", client):
                raise ApiError(400, "Bad upload.")
            n = int(self.headers.get("Content-Length") or 0)
            if n > 4_000_000:
                raise ApiError(413, "Image is too big (max 4 MB).")
            raw = self.rfile.read(n)
            ext = "jpg" if raw.startswith(b"\xff\xd8\xff") else "png" if raw.startswith(b"\x89PNG\r\n\x1a\n") else \
                "webp" if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP" else ""
            if not ext:
                raise ApiError(400, "Please upload a JPG, PNG or WebP image.")
            path = f"{client}/{secrets.token_hex(8)}.{ext}"
            storage("POST", path, raw, types[ext], bucket="snapshots")
            return self.send_json(200, {"ok": True, "path": path, "size": n})
        if method == "POST" and p == "/api/snaps/delete":
            path = str(self.body().get("path", ""))
            if not path_ok(path):
                raise ApiError(400, "Bad file.")
            storage("DELETE", path, bucket="snapshots")
            return self.send_json(200, {"ok": True})
        raise ApiError(404, "Not found.")


def storage(method, path, data=None, ctype=None, bucket="resumes"):
    h = {"apikey": KEY, "Authorization": "Bearer " + KEY}
    if ctype:
        h["Content-Type"] = ctype
        h["x-upsert"] = "true"
    req = urllib.request.Request(f"{URL}/storage/v1/object/{bucket}/{path}", method=method, headers=h, data=data)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        raise ApiError(404 if e.code in (400, 404) else 502, "File not found." if e.code in (400, 404) else "Storage error.")
