#!/usr/bin/env python3
"""Morgue Feed server. Standard library only, so nothing to install to start.
Secrets (Replit lock icon): OWNER_KEY (required), then optionally
TUMBLR_KEY, TUMBLR_SECRET, OAUTH_TOKEN, OAUTH_SECRET, ANTHROPIC_API_KEY."""
import base64, glob, hashlib, hmac, importlib.util, json, os, random, re, secrets, shutil
import sqlite3, subprocess, sys, threading, time, traceback, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
env = os.environ.get
OWNER_KEY = env("OWNER_KEY")
TK = [env(k) for k in ("TUMBLR_KEY", "TUMBLR_SECRET", "OAUTH_TOKEN", "OAUTH_SECRET")]
LIVE = all(TK)
AI_KEY = env("ANTHROPIC_API_KEY")
MODEL = env("SCAN_MODEL", "claude-haiku-5-5")
DL = os.path.join(BASE, "downloads"); os.makedirs(DL, exist_ok=True)
UA = {"User-Agent": "Mozilla/5.0"}
if not OWNER_KEY:
    sys.exit("Add a secret named OWNER_KEY (any long random text) and run again.")

# ---------- database ----------
db = sqlite3.connect(os.path.join(BASE, "app.db"), check_same_thread=False, isolation_level=None)
db.row_factory = sqlite3.Row
_lock = threading.RLock()
db.executescript("""
create table if not exists users(name text primary key collate nocase,email text,ip text,hash text,plan text,licence text,
  joined integer,seen integer,gens integer,status text,agreed integer,expires integer);
create table if not exists keys(code text primary key,dur text,revoked integer default 0,made integer,used text);
create table if not exists events(id integer primary key autoincrement,t integer,u text,type text,msg text,meta text);
create table if not exists sess(tok text primary key,u text,role text,exp integer);
create table if not exists kv(u text,k text,v text,primary key(u,k));
create table if not exists seen(u text,fp text,primary key(u,fp));
create table if not exists imgs(id text primary key,url text);""")

def q(sql, *a):
    with _lock: return [dict(r) for r in db.execute(sql, a).fetchall()]
def run(sql, *a):
    with _lock: db.execute(sql, a)
now = lambda: int(time.time() * 1000)
def kget(u, k, d=None):
    r = q("select v from kv where u=? and k=?", u, k); return json.loads(r[0]["v"]) if r else d
def kset(u, k, v): run("insert or replace into kv values(?,?,?)", u, k, json.dumps(v))
def ev(u, t, msg, **m): run("insert into events(t,u,type,msg,meta) values(?,?,?,?,?)", now(), u, t, msg[:140], json.dumps(m))

# ---------- passwords, sessions, limits ----------
def hpw(pw, salt=None):
    salt = salt or secrets.token_hex(8)
    return f"scrypt${salt}$" + hashlib.scrypt(pw.encode(), salt=salt.encode(), n=2**14, r=8, p=1, dklen=32).hex()
def vpw(pw, h): return hmac.compare_digest(hpw(pw, h.split("$")[1]), h)
DAYS = {"7 days": 7, "30 days": 30, "Lifetime": None}
def expires(dur): d = DAYS.get(dur); return now() + d * 86400000 if d else None
def new_sess(u, role):
    tok = secrets.token_urlsafe(32); run("insert into sess values(?,?,?,?)", tok, u, role, now() + 30 * 86400000); return tok
def get_sess(h):
    m = re.search(r"sid=([\w-]+)", h.headers.get("Cookie", ""))
    r = q("select * from sess where tok=? and exp>?", m.group(1), now()) if m else None
    if not r: return None
    s = r[0]
    if s["role"] == "customer":
        u = q("select status,expires,plan from users where name=?", s["u"])
        if not u or u[0]["status"] != "active" or (u[0]["expires"] and u[0]["expires"] < now()): return None
        s["plan"] = u[0]["plan"]
    return s
tries = {}
def limited(ip):
    tries[ip] = [x for x in tries.get(ip, []) if x > time.time() - 600]; return len(tries[ip]) >= 10
def strike(ip): tries.setdefault(ip, []).append(time.time())
def setck(h, tok, age=2592000):
    sec = "; Secure" if h.headers.get("X-Forwarded-Proto") == "https" else ""
    h.extra = [("Set-Cookie", f"sid={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age={age}{sec}")]

# ---------- account routes ----------
def me(h, s, b, qs):
    if not s: return {}
    return {"name": s["u"], "role": s["role"], "plan": "Owner · never expires" if s["role"] == "owner" else "Customer · " + s["plan"]}
def signup(h, s, b, qs):
    ip = h.ip()
    if limited(ip): raise ValueError("Too many tries. Wait a few minutes.")
    n = str(b.get("username", "")).strip(); pw = str(b.get("password", "")); k = str(b.get("key", "")).strip().upper()
    if not b.get("agree"): raise ValueError("You need to agree to the notice first.")
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,20}", n): raise ValueError("Username: 3 to 20 letters, numbers, dots or underscores.")
    if not 6 <= len(pw) <= 200: raise ValueError("Password needs at least 6 characters.")
    if q("select 1 from users where name=?", n): raise ValueError("That username is taken.")
    kr = q("select * from keys where code=? and revoked=0 and used is null", k)
    if not kr: strike(ip); raise ValueError("That license key isn't valid.")
    dur = kr[0]["dur"]
    run("insert into users values(?,?,?,?,?,?,?,?,?,?,?,?)", n, "", ip, hpw(pw), dur, k, now(), now(), 0, "active", now(), expires(dur))
    run("update keys set used=? where code=?", n, k)
    ev(n, "signup", "created an account"); setck(h, new_sess(n, "customer"))
    return {"name": n, "role": "customer", "plan": "Customer · " + dur}
def login(h, s, b, qs):
    ip = h.ip()
    if limited(ip): raise ValueError("Too many tries. Wait a few minutes.")
    r = q("select * from users where name=?", str(b.get("username", "")).strip())
    if not r or not vpw(str(b.get("password", "")), r[0]["hash"]): strike(ip); raise ValueError("Wrong username or password.")
    u = r[0]
    if u["status"] != "active": raise ValueError("This account is banned.")
    if u["expires"] and u["expires"] < now(): raise ValueError("Your plan has expired.")
    run("update users set seen=?,ip=? where name=?", now(), ip, u["name"]); ev(u["name"], "login", "logged in")
    setck(h, new_sess(u["name"], "customer"))
    return {"name": u["name"], "role": "customer", "plan": "Customer · " + u["plan"]}
def owner(h, s, b, qs):
    ip = h.ip()
    if limited(ip): raise ValueError("Too many tries. Wait a few minutes.")
    if not hmac.compare_digest(str(b.get("key", "")).encode(), OWNER_KEY.encode()): strike(ip); raise ValueError("That isn't the owner key.")
    setck(h, new_sess("owner", "owner")); return {"name": "owner", "role": "owner", "plan": "Owner · never expires"}
def logout(h, s, b, qs):
    m = re.search(r"sid=([\w-]+)", h.headers.get("Cookie", ""))
    if m: run("delete from sess where tok=?", m.group(1))
    setck(h, "", 0); return {"ok": True}

# ---------- feed: source, scanner, duplicates ----------
def oauth1(method, url, params):
    ck, cs, tk, ts = TK; enc = lambda s: urllib.parse.quote(str(s), safe="~")
    o = {"oauth_consumer_key": ck, "oauth_nonce": secrets.token_hex(8), "oauth_signature_method": "HMAC-SHA1",
         "oauth_timestamp": str(int(time.time())), "oauth_token": tk, "oauth_version": "1.0"}
    allp = {**params, **o}
    base = "&".join([method, enc(url), enc("&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(allp.items())))])
    o["oauth_signature"] = base64.b64encode(hmac.new((enc(cs) + "&" + enc(ts)).encode(), base.encode(), hashlib.sha1).digest()).decode()
    return "OAuth " + ", ".join(f'{enc(k)}="{enc(v)}"' for k, v in o.items())
def posts_live(off):
    url = "https://api.tumblr.com/v2/user/dashboard"; p = {"limit": "20", "offset": str(off), "type": "photo"}
    rq = urllib.request.Request(url + "?" + urllib.parse.urlencode(p), headers={**UA, "Authorization": oauth1("GET", url, p)})
    posts = json.load(urllib.request.urlopen(rq, timeout=30))["response"]["posts"]
    return [(hashlib.sha1(ph["original_size"]["url"].encode()).hexdigest()[:16], ph["original_size"]["url"])
            for po in posts for ph in po.get("photos", [])]
def demo_posts(u):
    old = q("select fp from seen where u=? limit 300", u); out = []
    for _ in range(12):
        if old and random.random() < .12:
            r = q("select url from imgs where id=?", (fp := random.choice(old)["fp"]))
            if r: out.append((fp, r[0]["url"])); continue
        c = random.choices(["male", "female", "anime", "other"], [.34, .30, .20, .16])[0]
        tg = ",".join(t for t, p in (("blood", .35), ("low quality", .55)) if random.random() < p)
        url = f"demo:{random.randrange(1, 10**6)}:{c}:{tg}:{random.choice([95, 91, 88, 84, 78, 52, 44])}"
        out.append(("d" + hashlib.sha1(url.encode()).hexdigest()[:15], url))
    return out

# ---------- the mini AI: classify every image ----------
PROMPT = ('Classify this image for a profile-picture finder. Reply with only JSON: '
          '{"category":"male"|"female"|"anime"|"other","confidence":0-100,"blood":true|false,"low_quality":true|false}. '
          'male = a man or boy is the main subject. female = a woman or girl is the main subject. '
          'anime = anime, manga, cartoon, or drawn/illustrated characters of any gender. other = no clear person (objects, places, text). '
          'confidence = how sure you are of the category; if you cannot tell, give a low number. '
          'blood = visible blood, gore makeup, or wounds. low_quality = blurry, tiny, grainy or heavily compressed.')
THRESHOLD = 70   # below this confidence, a male/female/anime guess goes to "uncertain"
def finish(c, conf, tags):
    if c in ("male", "female", "anime"):
        return {"cat": "uncertain" if conf < THRESHOLD else c, "guess": c, "conf": conf, "tags": tags}
    return {"cat": "other", "guess": "other", "conf": conf, "tags": tags}
def classify(url):
    if url.startswith("demo:"):
        _, _, c, t, cf = url.split(":"); return finish(c, int(cf), [x for x in t.split(",") if x])
    try:
        body = {"model": MODEL, "max_tokens": 80, "messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "url", "url": url}}, {"type": "text", "text": PROMPT}]}]}
        rq = urllib.request.Request("https://api.anthropic.com/v1/messages", json.dumps(body).encode(),
            {"x-api-key": AI_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json"})
        txt = json.load(urllib.request.urlopen(rq, timeout=45))["content"][0]["text"]
        j = json.loads(re.search(r"\{.*\}", txt, re.S).group(0))
        return finish(j.get("category"), int(j.get("confidence", 0)),
                      [t for t, k in (("blood", "blood"), ("low quality", "low_quality")) if j.get(k)])
    except Exception:   # a failed scan is never guessed: it lands in "uncertain"
        return {"cat": "uncertain", "guess": "", "conf": 0, "tags": []}

# ---------- scan job: grab 10-25 images, classify them all, sort into categories ----------
jobs = {}; _jl = threading.Lock()
def scan_start(h, s, b, qs):
    u = s["u"]; n = min(25, max(10, int(b.get("n") or 25))); blocker = bool(b.get("blocker", True))
    if LIVE and not AI_KEY: raise ValueError("Add the ANTHROPIC_API_KEY secret to turn on scanning.")
    if jobs.get(u, {}).get("state") == "running": raise ValueError("A scan is already running.")
    jobs[u] = {"state": "running", "total": n, "done": 0, "items": [], "dupes": 0, "error": ""}
    threading.Thread(target=scan_run, args=(u, n, blocker), daemon=True).start(); return {"ok": True}
def scan_run(u, n, blocker):
    j = jobs[u]
    try:
        fresh, rounds = [], 0
        while len(fresh) < n and rounds < 10:
            rounds += 1
            raw = posts_live((rounds - 1) * 20) if LIVE else demo_posts(u)
            if not raw: break
            for fp, url in raw:
                if len(fresh) >= n: break
                if url.lower().split("?")[0].endswith(".gif"): continue          # images only for now
                if (blocker and q("select 1 from seen where u=? and fp=?", u, fp)) or any(f[0] == fp for f in fresh):
                    j["dupes"] += 1; continue
                fresh.append((fp, url))
        j["total"] = len(fresh)
        for fp, url in fresh:
            run("insert or ignore into seen values(?,?)", u, fp); run("insert or replace into imgs values(?,?)", fp, url)
        def one(x):
            r = classify(x[1]); r.update(id=x[0], gif=False)
            with _jl: j["items"].append(r); j["done"] += 1
        with ThreadPoolExecutor(8) as ex: list(ex.map(one, fresh))
        c = {k: sum(i["cat"] == k for i in j["items"]) for k in ("male", "female", "anime", "uncertain", "other")}
        tc = {t: sum(t in i["tags"] for i in j["items"]) for t in ("blood", "low quality")}
        kset(u, "scan", {"items": j["items"], "dupes": j["dupes"]})
        ev(u, "find", f"scanned {len(fresh)}: {c['male']} male, {c['female']} female, {c['anime']} anime, {c['uncertain']} uncertain", counts=c, tagc=tc, dupes=j["dupes"])
        run("update users set gens=gens+1,seen=? where name=?", now(), u); j["state"] = "done"
    except urllib.error.URLError: j["state"] = "error"; j["error"] = "Couldn't reach your feed. Check the keys and try again."
    except Exception: traceback.print_exc(); j["state"] = "error"; j["error"] = "The scan failed. Try again."
def scan_status(h, s, b, qs):
    u = s["u"]; j = jobs.get(u); seen = q("select count(*) c from seen where u=?", u)[0]["c"]
    last = None if j else kget(u, "scan")
    if j: d = {"state": j["state"], "total": j["total"], "done": j["done"], "items": list(j["items"]), "dupes": j["dupes"], "error": j["error"]}
    elif last: d = {"state": "done", "total": len(last["items"]), "done": len(last["items"]), "items": last["items"], "dupes": last["dupes"], "error": ""}
    else: d = {"state": "idle", "total": 0, "done": 0, "items": [], "dupes": 0, "error": ""}
    d["seen"] = seen; return d
def clear_seen(h, s, b, qs): run("delete from seen where u=?", s["u"]); return {"seen": 0}
def demo_svg(seed, cat, blood):
    r = random.Random(seed); hu = [350, 200, 280, 20, 160][seed % 5]; fig = ""
    if cat == "other":
        fig = "".join(f'<path d="M{x} 300V{y}q0-26 22-26t22 26V300z"/>' for x, y in ((30, 170), (92, 140), (160, 190)))
    else:
        fig = '<ellipse cx="120" cy="126" rx="36" ry="39"/><ellipse cx="120" cy="306" rx="82" ry="84"/>'
        if cat == "female": fig += '<rect x="74" y="90" width="92" height="114"/>'
        if cat == "male": fig += '<rect x="89" y="81" width="62" height="14"/><rect x="125" y="150" width="34" height="4" fill="#ece8e0"/>'
        if cat == "anime": fig += '<circle cx="104" cy="130" r="11" fill="#ece8e0"/><circle cx="136" cy="130" r="11" fill="#ece8e0"/><circle cx="104" cy="132" r="5" fill="#08060a"/><circle cx="136" cy="132" r="5" fill="#08060a"/>'
    if blood and cat != "other": fig += f'<path d="M{96+r.random()*48:.0f} 150 Q150 180 {108+r.random()*60:.0f} 240" stroke="#aa1428" stroke-width="8" stroke-linecap="round" fill="none"/>'
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 300"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
            f'<stop offset="0" stop-color="hsl({hu},30%,8%)"/><stop offset="1" stop-color="hsl({hu+30},40%,22%)"/></linearGradient></defs>'
            f'<rect width="240" height="300" fill="url(#g)"/><g fill="#08060a" fill-opacity=".88">{fig}</g></svg>')

# ---------- folders, events, downloads ----------
def state_get(h, s, b, qs): return {"folders": kget(s["u"], "folders", [])}
def state_put(h, s, b, qs):
    f = b.get("folders")
    if not isinstance(f, list) or len(json.dumps(f)) > 200000: raise ValueError("Bad data.")
    kset(s["u"], "folders", f); return {"ok": True}
def event(h, s, b, qs):
    t = b.get("type")
    if t not in ("save", "crop"): raise ValueError("Bad event.")
    ev(s["u"], t, str(b.get("msg", ""))[:120], **({"n": int(b["n"])} if t == "save" and str(b.get("n", "")).isdigit() else {})); return {"ok": True}
def ytdlp():
    if importlib.util.find_spec("yt_dlp"): return [sys.executable, "-m", "yt_dlp"]
    p = shutil.which("yt-dlp"); return [p] if p else None
def download(url, kind, ql):
    if not re.fullmatch(r"https?://\S+", url): raise ValueError("That doesn't look like a link.")
    for f in glob.glob(DL + "/*"):
        if time.time() - os.path.getmtime(f) > 7200: os.remove(f)
    tok = secrets.token_hex(8); out = f"{DL}/{tok}.%(ext)s"
    m = re.search(r"\.(jpe?g|png|gif|webp)(\?.*)?$", url, re.I)
    if kind == "image" and m:
        data = urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30).read(30_000_000)
        files = [f"{DL}/{tok}.{m.group(1).lower()}"]; open(files[0], "wb").write(data)
    else:
        y = ytdlp()
        if not y: raise ValueError("The downloader isn't installed on the server yet (add the yt-dlp package).")
        hgt = {"720p": 720, "480p": 480}.get(ql); fmt = f"best[height<={hgt}]/best" if hgt else "best"
        if kind == "audio": fmt = "bestaudio/best"
        r = subprocess.run(y + ["--no-playlist", "--max-filesize", "200M", "-f", fmt, "-o", out, url], capture_output=True, text=True, timeout=240)
        files = glob.glob(f"{DL}/{tok}.*")
        if r.returncode or not files: raise ValueError("Couldn't get that one. Check the link and try again.")
        if kind == "gif":
            ff = shutil.which("ffmpeg")
            if not ff: raise ValueError("GIF conversion needs ffmpeg on the server.")
            g = f"{DL}/{tok}.gif"
            subprocess.run([ff, "-y", "-i", files[0], "-vf", "fps=12,scale=480:-1:flags=lanczos", g], capture_output=True, timeout=240)
            os.remove(files[0]); files = [g] if os.path.exists(g) else []
            if not files: raise ValueError("GIF conversion failed.")
    return {"token": tok, "label": kind.capitalize(), "size": f"{os.path.getsize(files[0])/1e6:.1f} MB"}
def dl(h, s, b, qs):
    kind = b.get("kind") if b.get("kind") in ("video", "gif", "audio", "image") else "video"
    res = download(str(b.get("url", "")).strip(), kind, str(b.get("quality", "Best")))
    ev(s["u"], "download", f"{kind} download from a pasted link"); return res

# ---------- owner routes ----------
def adm_overview(h, s, b, qs):
    us = [{"name": x["name"], "email": x["email"], "ip": x["ip"], "hash": x["hash"], "plan": x["plan"], "key": x["licence"],
           "joined": x["joined"], "seen": x["seen"], "gens": x["gens"], "status": x["status"]} for x in q("select * from users")]
    evs = []
    for e in q("select * from events order by id desc limit 300"):
        d = {"t": e["t"], "u": e["u"], "type": e["type"], "msg": e["msg"]}; d.update(json.loads(e["meta"] or "{}")); evs.append(d)
    return {"users": us, "events": evs}
def adm_user(h, s, b, qs):
    n, act = str(b.get("name", "")), b.get("act"); r = q("select * from users where name=?", n)
    if not r: raise ValueError("No such account.")
    n = r[0]["name"]
    if act == "ban": run("update users set status=? where name=?", "active" if r[0]["status"] == "banned" else "banned", n)
    elif act == "del": run("delete from users where name=?", n)
    elif act == "pw":
        t = secrets.token_urlsafe(6); run("update users set hash=? where name=?", hpw(t), n)
        run("delete from sess where u=?", n); return {"temp": t}
    else: raise ValueError("Bad action.")
    run("delete from sess where u=?", n) if act != "ban" or q("select status from users where name=?", n)[0]["status"] == "banned" else None
    return {"ok": True}
def adm_seed(h, s, b, qs):
    names = ["gravewalker", "moth.exe", "paleroom", "static_saint", "lowbattery", "velvet.rot", "cellar_door", "nullwave", "ghostcam", "dust.angel"]
    for i, base in enumerate(names):
        n = base + str(random.randrange(10, 99))
        run("insert or ignore into users values(?,?,?,?,?,?,?,?,?,?,?,?)", n, re.sub(r"[^a-z0-9]", "", n) + "@example.com",
            f"{['192.0.2','198.51.100','203.0.113'][i%3]}.{random.randrange(10,250)}", hpw("test1234"), ["7 days", "30 days", "Lifetime"][i % 3],
            "TEST-" + secrets.token_hex(3).upper(), now() - random.randrange(1, 60) * 86400000, now() - random.randrange(1, 70) * 3600000,
            random.randrange(0, 120), "banned" if i == 4 else "active", now(), None)
    return {"ok": True}
def adm_keys(h, s, b, qs): return {"keys": [{"key": k["code"], "dur": k["dur"], "off": bool(k["revoked"]), "used": k["used"]} for k in q("select * from keys order by made desc")]}
def adm_newkey(h, s, b, qs):
    dur = b.get("dur") if b.get("dur") in DAYS else "30 days"; c = "-".join("".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=4)) for _ in range(3))
    run("insert into keys(code,dur,made) values(?,?,?)", c, dur, now()); return {"key": c}
def adm_keytoggle(h, s, b, qs): run("update keys set revoked=1-revoked where code=?", str(b.get("key", ""))); return {"ok": True}

ROUTES = {("GET", "/api/me"): me, ("POST", "/api/signup"): signup, ("POST", "/api/login"): login, ("POST", "/api/owner"): owner,
          ("POST", "/api/logout"): logout, ("POST", "/api/scan"): scan_start, ("GET", "/api/scan"): scan_status, ("POST", "/api/clear-seen"): clear_seen,
          ("GET", "/api/state"): state_get, ("PUT", "/api/state"): state_put, ("POST", "/api/event"): event, ("POST", "/api/dl"): dl,
          ("GET", "/api/admin/overview"): adm_overview, ("POST", "/api/admin/user"): adm_user, ("POST", "/api/admin/seed"): adm_seed,
          ("GET", "/api/admin/keys"): adm_keys, ("POST", "/api/admin/newkey"): adm_newkey, ("POST", "/api/admin/keytoggle"): adm_keytoggle}
PUBLIC = {"me", "signup", "login", "owner", "logout"}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def ip(self): return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
    def send(self, code, body, ct="application/json", extra=()):
        if not isinstance(body, (bytes, bytearray)): body = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Referrer-Policy", "no-referrer")
        for k, v in extra: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def err(self, code, msg): self.send(code, {"error": msg})
    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def route(self, m):
        self.extra = []
        try:
            u = urllib.parse.urlparse(self.path); p = u.path; qs = urllib.parse.parse_qs(u.query)
            if m == "GET" and p in ("/", "/index.html"):
                return self.send(200, open(os.path.join(BASE, "index.html"), "rb").read(), "text/html; charset=utf-8")
            if not p.startswith("/api/"): return self.err(404, "Not found")
            body = {}
            if m != "GET":
                o = self.headers.get("Origin")
                if o and urllib.parse.urlparse(o).netloc != self.headers.get("Host"): return self.err(403, "Blocked")
                n = int(self.headers.get("Content-Length") or 0)
                if n > 300000: return self.err(413, "Too big")
                body = json.loads(self.rfile.read(n) or b"{}")
            s = get_sess(self)
            if m == "GET" and p.startswith("/api/img/"): return self.img(s, p[9:])
            if m == "GET" and p.startswith("/api/file/"): return self.file(s, p[10:])
            fn = ROUTES.get((m, p))
            if not fn: return self.err(404, "Not found")
            if fn.__name__ not in PUBLIC and not s: return self.err(401, "Please log in.")
            if fn.__name__.startswith("adm_") and s["role"] != "owner": return self.err(403, "Owner only.")
            self.send(200, fn(self, s, body, qs), extra=self.extra)
        except ValueError as e: self.err(400, str(e))
        except Exception: traceback.print_exc(); self.err(500, "Something went wrong on the server.")
    def img(self, s, id):
        if not s: return self.err(401, "Please log in.")
        r = q("select url from imgs where id=?", id)
        if not r: return self.err(404, "Not found")
        url = r[0]["url"]; cache = [("Cache-Control", "private, max-age=86400")]
        if url.startswith("demo:"):
            _, sd, c, t, _cf = url.split(":"); return self.send(200, demo_svg(int(sd), c, "blood" in t).encode(), "image/svg+xml", cache)
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r2:
            ct = r2.headers.get("Content-Type", ""); data = r2.read(15_000_000)
        if not ct.startswith("image/"): return self.err(415, "Not an image")
        self.send(200, data, ct, cache)
    def file(self, s, tok):
        if not s: return self.err(401, "Please log in.")
        fs = glob.glob(f"{DL}/{tok}.*") if re.fullmatch(r"[0-9a-f]{16}", tok) else []
        if not fs: return self.err(404, "Expired. Download it again.")
        self.send(200, open(fs[0], "rb").read(), "application/octet-stream",
                  [("Content-Disposition", f'attachment; filename="download{os.path.splitext(fs[0])[1]}"')])

if __name__ == "__main__":
    port = int(env("PORT", 8080))
    print("Feed:", "LIVE" if LIVE else "DEMO (add the Tumblr secrets to go live)", "| Scanner:", "on" if AI_KEY else "off", "| Port:", port)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
