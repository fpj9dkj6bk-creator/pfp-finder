#!/usr/bin/env python3
"""Morgue Feed server. Standard library only, so nothing to install to start.
Secrets (Replit lock icon): OWNER_KEY (required), then optionally
TUMBLR_KEY, TUMBLR_SECRET, OAUTH_TOKEN, OAUTH_SECRET, ANTHROPIC_API_KEY."""
import base64, glob, hashlib, hmac, importlib.util, io, json, os, random, re, secrets, shutil
import signal, sqlite3, subprocess, sys, threading, time, traceback, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
env = os.environ.get
OWNER_KEY = env("OWNER_KEY")
TK = [env(k) for k in ("TUMBLR_KEY", "TUMBLR_SECRET", "OAUTH_TOKEN", "OAUTH_SECRET")]
LIVE = all(TK)
GEMINI_KEY = env("GEMINI_API_KEY")   # free option from Google AI Studio
GEMINI_MODEL = env("GEMINI_MODEL")   # leave empty: the server picks a free Gemini model by itself
ENGINE = "gemini" if GEMINI_KEY else "basic"
MODEL = env("SCAN_MODEL", "claude-haiku-5-5")
DL = os.path.join(BASE, "downloads"); os.makedirs(DL, exist_ok=True)
UA = {"User-Agent": "Mozilla/5.0"}
TUMBLR_BASE = env("TUMBLR_BASE", "https://api.tumblr.com")
try: from PIL import Image   # optional: lets the scanner read GIFs and shrink big pictures
except Exception: Image = None
if not OWNER_KEY:
    sys.exit("Add a secret named OWNER_KEY (any long random text) and run again.")

# ---------- backup: Render's free plan wipes local files when it sleeps. This keeps a copy in a PRIVATE GitHub repo. ----------
BK_TOKEN, BK_REPO, BK_FILE = env("BACKUP_TOKEN"), env("BACKUP_REPO"), "app.db"
DBFILE = os.path.join(BASE, "app.db"); _dirty = [0]
def gh(method, path, body=None, raw=False):
    h = {"Authorization": "Bearer " + BK_TOKEN, "User-Agent": "feed", "Accept": "application/vnd.github.raw+json" if raw else "application/vnd.github+json"}
    rq = urllib.request.Request(f"https://api.github.com/repos/{BK_REPO}/contents/{path}", json.dumps(body).encode() if body else None, h, method=method)
    return urllib.request.urlopen(rq, timeout=60).read()
def restore_backup():
    if not (BK_TOKEN and BK_REPO) or os.path.exists(DBFILE): return
    try: open(DBFILE, "wb").write(gh("GET", BK_FILE, raw=True)); print("Restored your data from the backup repo.")
    except urllib.error.HTTPError as e: print("No backup found yet." if e.code == 404 else f"Backup restore failed (error {e.code}).")
    except Exception as e: print("Backup restore failed:", e)
restore_backup()

# ---------- database ----------
db = sqlite3.connect(DBFILE, check_same_thread=False, isolation_level=None)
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
    _dirty[0] = time.time()
now = lambda: int(time.time() * 1000)
def kget(u, k, d=None):
    r = q("select v from kv where u=? and k=?", u, k); return json.loads(r[0]["v"]) if r else d
def kset(u, k, v): run("insert or replace into kv values(?,?,?)", u, k, json.dumps(v))
def do_backup():
    tmp = DBFILE + ".bak"
    with _lock:
        dst = sqlite3.connect(tmp); db.backup(dst); dst.close()
    data = open(tmp, "rb").read(); os.remove(tmp)
    try: sha = json.loads(gh("GET", BK_FILE)).get("sha")
    except urllib.error.HTTPError as e:
        if e.code != 404: raise
        sha = None
    body = {"message": "backup", "content": base64.b64encode(data).decode()}
    if sha: body["sha"] = sha
    gh("PUT", BK_FILE, body)
def backup_loop():
    last = 0
    while True:
        time.sleep(15); t = _dirty[0]
        if t > last and time.time() - t >= 10:   # something changed and it has been quiet for 10 seconds
            try: do_backup(); last = t
            except Exception as e: print("Backup failed:", e)
def on_term(*a):   # Render sends this just before it puts the app to sleep
    try:
        if BK_TOKEN and BK_REPO and _dirty[0]: do_backup()
    finally: os._exit(0)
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
def photo_urls(po):
    """(full_url, small_url, width, height) for each photo in a post. Handles old and new Tumblr formats."""
    out = []
    for ph in po.get("photos", []):
        o = ph["original_size"]; alts = sorted(ph.get("alt_sizes", []), key=lambda a: a.get("width", 0))
        out.append((o["url"], next((a["url"] for a in alts if a.get("width", 0) >= 400), o["url"]), o.get("width", 0), o.get("height", 0)))
    for blk in po.get("content", []):
        if blk.get("type") == "image" and blk.get("media"):
            ms = sorted(blk["media"], key=lambda m: m.get("width", 0)); big = ms[-1]
            out.append((big["url"], next((m["url"] for m in ms if m.get("width", 0) >= 400), big["url"]), big.get("width", 0), big.get("height", 0)))
    return out
_tl = threading.local()
def count_call():
    j = getattr(_tl, "job", None)
    if j is not None: j["calls"] = j.get("calls", 0) + 1
def sha(x): return hashlib.sha1(x.encode()).hexdigest()[:16]
def norm_url(url):
    """Same picture, same key: ignores the CDN host, the size folder (s1280x1920) and the size suffix (_500)."""
    p = urllib.parse.urlparse(url).path
    p = re.sub(r"/s\d+x\d+/", "/", p); p = re.sub(r"_(\d{2,4}|raw)(?=\.\w+$)", "", p)
    return re.sub(r"\.(jpe?g|png|gif|webp|pnj)$", "", p, flags=re.I)
def tumblr_get(path, params, retries=3):
    """Signed OAuth call with short back-off on 429."""
    count_call()
    url = f"{TUMBLR_BASE}/v2/{path}"
    p = {k: str(v) for k, v in params.items()}
    for attempt in range(retries):
        try:
            rq = urllib.request.Request(url + "?" + urllib.parse.urlencode(p),
                                        headers={**UA, "Authorization": oauth1("GET", url, p)})
            return json.load(urllib.request.urlopen(rq, timeout=30))["response"]
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
                continue
            raise
def tumblr_pub(path, params, retries=3):
    """Public endpoints (only need consumer key) with the same back-off."""
    count_call()
    url = f"{TUMBLR_BASE}/v2/{path}"
    p = {k: str(v) for k, v in {**params, "api_key": TK[0]}.items()}
    for attempt in range(retries):
        try:
            return json.load(urllib.request.urlopen(
                urllib.request.Request(url + "?" + urllib.parse.urlencode(p), headers=UA), timeout=30))["response"]
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
                continue
            raise
def list_following():
    names, off = [], 0
    while off < 3000:
        bl = tumblr_get("user/following", {"limit": 20, "offset": off}).get("blogs", [])
        names += [b["name"] for b in bl]
        if len(bl) < 20: break
        off += 20
    return names
def list_likes(max_pages=15):
    """Recent liked photo posts (offset wall ~1000). Returns list of post objects."""
    posts, off = [], 0
    for _ in range(max_pages):
        try:
            batch = tumblr_get("user/likes", {"limit": 20, "offset": off}).get("liked_posts", [])
        except urllib.error.HTTPError:
            break
        if not batch: break
        posts.extend([p for p in batch if p.get("type") == "photo" or photo_urls(p)])
        if len(batch) < 20: break
        off += 20
        if off >= 1000: break   # Tumblr likes offset wall
    return posts
def root_blog(po):
    """Best original poster name for a post (for stemming)."""
    name = (po.get("reblogged_root_name") or
            po.get("reblogged_from_name") or
            ((po.get("trail") or [{}])[-1].get("blog", {}) or {}).get("name") if po.get("trail") else None)
    if name: return str(name).lower().strip()
    return (po.get("blog_name") or (po.get("blog") or {}).get("name") or "").lower().strip() or None

def bad_blog_name(name):
    """Skip deactivated / empty / nonsense blog names."""
    if not name:
        return True
    n = str(name).lower().strip()
    if not n:
        return True
    if "deactivated" in n:
        return True
    if n in ("undefined", "null", "none", "blog", "www"):
        return True
    return False

def items_from_posts(posts, lane):
    out = []
    for po in posts:
        pid = str(po.get("id_string") or po.get("id"))
        root = str(po.get("reblogged_root_id") or pid)
        blog = (po.get("blog_name") or (po.get("blog") or {}).get("name") or "").lower()
        for i, (full, small, w, h) in enumerate(photo_urls(po)):
            out.append((sha(norm_url(full)), full, {
                "scan": small, "w": w, "h": h, "pid": pid, "root": root,
                "blog": blog, "lane": lane,
                "rk": "r" + sha(f"{root}:{i}"), "old": sha(full),
                "origin": root_blog(po)
            }))
    return out
def sources(u, cur, j):
    """Stem model – live expansion during a scan.
    Seeds: priority blogs + following + likes origins + owner seeds.
    Every scan randomizes order so two users never get the same sequence.
    Expansion only from blogs that produced a KEEPER (no random drift).
    """
    MAX_BLOGS = int(kget("_cfg", "max_blogs", 100) or 100)
    MAX_PAGES_PER_BLOG = int(kget("_cfg", "pages_per_blog", 4) or 4)
    MAX_TOTAL_PAGES = int(kget("_cfg", "max_total_pages", 220) or 220)

    PRIORITY = ["irrrronfi4", "pukinguts", "01craner", "iamfetish6666666", "caughtmasterdebating"]

    visited = set(cur.get("visited", []))
    queue = list(cur.get("queue", []))
    boff = cur.setdefault("boff", {})
    j.setdefault("expand", [])

    # Rebuild seed list whenever queue is empty (fixes 0-pages + enables shuffle every scan)
    if not queue:
        seeds = []
        for s in PRIORITY:
            s = s.lower().strip().replace(".tumblr.com", "")
            if s and s not in seeds and not bad_blog_name(s):
                seeds.append(s)
        for s in kget("_cfg", "seeds", []) or []:
            s = str(s).lower().strip().replace(".tumblr.com", "")
            if s and s not in seeds:
                seeds.append(s)
        try:
            following = list_following()
            j["log"].append(f"following {len(following)} blogs")
            for n in following:
                n = n.lower()
                if n and n not in seeds and not bad_blog_name(n):
                    seeds.append(n)
        except Exception as e:
            j["log"].append(f"following failed: {e}")
        try:
            liked = list_likes(max_pages=12)
            j["log"].append(f"likes: {len(liked)} photo posts")
            for po in liked:
                origin = root_blog(po)
                if origin and origin not in seeds and not bad_blog_name(origin):
                    seeds.append(origin)
                items = items_from_posts([po], "likes")
                if items:
                    yield "likes", items
        except Exception as e:
            j["log"].append(f"likes failed: {e}")

        # Full shuffle every time so scans (and different users) diverge immediately
        random.shuffle(seeds)
        queue = seeds[:MAX_BLOGS * 3]
        j["log"].append(f"stem seeds: {len(queue)} blogs (shuffled)")
        cur["queue"] = queue
        cur["visited"] = list(visited)
        if not queue:
            j["log"].append("WARNING: seed list empty after following + likes + priority")

    pages_done = 0
    while len(visited) < MAX_BLOGS and pages_done < MAX_TOTAL_PAGES:
        while j.get("expand"):
            origin = j["expand"].pop(0)
            if origin and not bad_blog_name(origin) and origin not in j.get("skip_blogs", set()) and origin not in visited and origin not in queue:
                # insert at a random early position so stem stays productive but order stays mixed
                pos = random.randint(0, min(5, len(queue)))
                queue.insert(pos, origin)
                j["log"].append(f"stem keep → {origin}")

        if not queue:
            # Still under target? Re-queue priority blogs for deeper pages instead of dying early
            if j.get("done", 0) < j.get("total", 25):
                for s in PRIORITY:
                    if s not in visited or boff.get(s, 0) < 80:
                        if s not in queue:
                            queue.append(s)
                            if s in visited:
                                visited.discard(s)  # allow another pass for deeper pages
                if queue:
                    j["log"].append(f"re-queued priority blogs for deeper pass ({len(queue)})")
                    cur["queue"] = queue
                    continue
            j["log"].append("queue empty — stopping stem")
            break

        name = queue.pop(0)
        if not name or name in visited or bad_blog_name(name) or name in j.get("skip_blogs", set()):
            if name and bad_blog_name(name):
                j["log"].append(f"skip deactivated/bad blog: {name}")
            elif name and name in j.get("skip_blogs", set()):
                j["log"].append(f"skip low-quality blog: {name}")
            continue
        visited.add(name)
        cur["visited"] = list(visited)
        cur["queue"] = queue

        for page in range(MAX_PAGES_PER_BLOG):
            off = boff.get(name, 0)
            try:
                posts = tumblr_get(
                    f"blog/{name}.tumblr.com/posts/photo",
                    {"limit": 20, "offset": off, "reblog_info": "true"}
                ).get("posts", [])
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    raise
                # 404 / 410 = deleted or gone — skip this blog for good
                if e.code in (404, 410):
                    j["log"].append(f"blog {name}: deleted/gone ({e.code}) — skip")
                    visited.add(name)
                    posts = []
                    break
                j["log"].append(f"blog {name}: error {e.code}")
                posts = []
            if not posts:
                j["log"].append(f"blog {name}: end at offset {off}")
                break

            j["log"].append(f"blog {name}: page {page+1} offset {off} → {len(posts)} posts")
            boff[name] = off + len(posts)
            pages_done += 1
            j["pages"] = pages_done

            items = items_from_posts(posts, "stem")
            if items:
                yield "stem", items

            if pages_done >= MAX_TOTAL_PAGES:
                break

        cur["boff"] = boff
        cur["queue"] = queue
        cur["visited"] = list(visited)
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

# ---------- the mini AI: Google Gemini (free key) looks at the pictures ----------
STYLE = (
    "The owner collects profile pictures with a very specific dark, staged-horror look. "
    "KEEP only when ALL of these are true: (1) a person is the clear main subject, (2) the image feels low-quality / grainy / compressed / flash or webcam or VHS / early-internet, "
    "NOT clean studio photography, (3) the mood is unsettling, macabre, captivity, or staged violence as aesthetic — examples the owner likes: "
    "gun or blade held as a prop against a neck or face, blood on skin boots or floor, latex or leather hoods masks gags collars rope used sparingly, "
    "kissing or close to a skull, pale or corpse-like makeup, distorted or partly hidden faces, dark outdoor night shots with weapons as props, "
    "soft pastel-with-rope or cigarette stills that still feel wrong or captive. "
    "Low quality, grain, blur and heavy compression are GOOD. "
    "STRICT BONDAGE RULE: reject images that are primarily bondage / restraint focused (full body rope bondage, elaborate shibari, hogtie, heavy chains as the main subject, "
    "or multiple restraint devices dominating the frame). Occasional light collar, gag, or single rope is acceptable only if the overall mood is still horror/captivity and not pure fetish bondage. "
    "If the picture is mostly about the restraints themselves rather than the person + horror mood, verdict offstyle. "
    "DO NOT KEEP: (object) no person as main subject, pure objects rooms animals food; "
    "(text) memes screenshots quotes heavy text; "
    "(polished) sharp bright professional fashion or studio shots even if dark clothing; "
    "(offstyle) normal selfies, smiling portraits, bright casual photos, crowds, pure bondage/fetish restraint sets, or anything that lacks the staged-horror / captivity mood. "
    "When unsure, prefer reject (offstyle) over keep."
)
SCHEMA = (
    'Reply with ONLY a JSON array, one object per image, in order: '
    '[{"i":1,"category":"male"|"female"|"anime"|"hidden"|"other",'
    '"verdict":"keep"|"object"|"text"|"polished"|"offstyle","confidence":0-100,"fit":0-100,'
    '"blood":true|false,"low_quality":true|false,"minor":true|false,"reason":"max 8 words"}]. '
    'verdict keep ONLY if it matches the KEEP description; otherwise the matching DO NOT KEEP word. '
    'fit = how well it matches the owner look (0 not at all, 100 perfect). '
    'male/female = gender of main subject when visible enough to judge; anime = drawn/cartoon; '
    'hidden = person present but face covered/cropped/silhouette; other = no person. '
    'confidence under 60 if guessing. blood = visible blood or gore makeup. low_quality = grainy/blurry/compressed. '
    'minor = person could plausibly be under 18 — if true you MUST set verdict offstyle or skip.'
)
THRESHOLD = int(env("THRESHOLD", "70"))
GROUP = 10
def feedback_blurb():
    """Short text from recent owner corrections + reference notes, injected into the prompt."""
    fb = kget("_cfg", "feedback", [])[-30:]
    refs = kget("_cfg", "refs", [])[-12:]
    parts = []
    if refs:
        notes = [str(r.get("note") or "").strip() for r in refs if str(r.get("note") or "").strip()]
        if notes:
            parts.append("Owner reference notes (match this look): " + "; ".join(notes[:8]))
        parts.append(f"Owner has uploaded {len(refs)} reference photo(s) of the exact style to keep.")
    if fb:
        good = [x for x in fb if x.get("want") == "keep"]
        bad = [x for x in fb if x.get("want") == "reject"]
        if good:
            parts.append("Owner marked these as SHOULD KEEP (learn from them): " +
                         "; ".join(f"{g.get('reason') or g.get('id','')}" for g in good[-8:]))
        if bad:
            parts.append("Owner marked these as SHOULD REJECT: " +
                         "; ".join(f"{b.get('reason') or b.get('why') or b.get('id','')}" for b in bad[-8:]))
    return " ".join(parts)
def prompt(n=1):
    r = kget("_cfg", "rules", "")
    extra = feedback_blurb()
    return ("You sort images for a profile-picture finder. " + STYLE +
            (" Extra rules from the owner, follow them: " + r + "." if r else "") +
            (" " + extra if extra else "") +
            f" You will get {n} image(s). " + SCHEMA)
def num(x, d=0):
    try: return int(float(x))
    except Exception: return d
def finish(c, conf, tags, reason="", fit=None, minor=False, verdict="keep"):
    base = {"tags": tags, "reason": reason, "fit": fit, "minor": bool(minor), "conf": conf,
            "verdict": verdict if verdict in ("keep", "object", "text", "polished", "offstyle") else "keep"}
    if c == "hidden": return {**base, "cat": "uncertain", "guess": ""}
    if c in ("male", "female", "anime"): return {**base, "cat": "uncertain" if conf < THRESHOLD else c, "guess": c}
    return {**base, "cat": "other", "guess": "other"}
def classify_demo(url):
    _, sd, c, t, cf = url.split(":"); sd = int(sd)
    v = "object" if c == "other" else "text" if sd % 20 == 0 else "polished" if sd % 9 == 0 else "keep"
    return finish(c, int(cf), [x for x in t.split(",") if x], "demo image", 30 + sd % 66, False, v)
GEM = env("GEMINI_BASE", "https://generativelanguage.googleapis.com") + "/v1beta/"
_model = None
def gem_model():
    global _model
    if GEMINI_MODEL: return GEMINI_MODEL
    if not _model:
        rq = urllib.request.Request(GEM + "models?pageSize=200", headers={"x-goog-api-key": GEMINI_KEY})
        names = [m["name"].split("/")[-1] for m in json.load(urllib.request.urlopen(rq, timeout=30)).get("models", []) if "generateContent" in m.get("supportedGenerationMethods", [])]
        ok = [n for n in names if n.startswith("gemini") and "flash" in n and not re.search(r"image|tts|live|audio|embed|robot|computer|exp|thinking|native|learnlm", n)]
        if not ok: raise RuntimeError("no Gemini model found for this key")
        def score(n): v = re.search(r"gemini-(\d+(?:\.\d+)?)", n); return ("lite" in n, "preview" not in n, float(v.group(1)) if v else 0)
        _model = max(ok, key=score); print("Gemini model:", _model)
    return _model
class Blocked(Exception): pass
class DailyLimit(Exception): pass
_daily = [0]
def gem_call(parts):
    global _model
    body = {"contents": [{"parts": parts}], "generationConfig": {"temperature": 0, "responseMimeType": "application/json", "maxOutputTokens": 4000},
            "safetySettings": [{"category": c, "threshold": "BLOCK_NONE"} for c in
                               ("HARM_CATEGORY_HARASSMENT", "HARM_CATEGORY_HATE_SPEECH", "HARM_CATEGORY_SEXUALLY_EXPLICIT", "HARM_CATEGORY_DANGEROUS_CONTENT")]}
    for attempt in range(4):   # free tier rate-limits: wait and retry
        rq = urllib.request.Request(GEM + f"models/{gem_model()}:generateContent", json.dumps(body).encode(), {"x-goog-api-key": GEMINI_KEY, "content-type": "application/json"})
        try: out = json.load(urllib.request.urlopen(rq, timeout=90)); break
        except urllib.error.HTTPError as e:
            if e.code == 429:
                try: txt = (e.read() or b"").decode("utf8", "ignore").lower().replace(" ", "")
                except Exception: txt = ""
                if "perday" in txt: raise DailyLimit()
                if attempt < 3: time.sleep(8 * (attempt + 1)); continue
            if e.code == 404 and not GEMINI_MODEL and attempt < 3: _model = None; continue
            raise
    c = (out.get("candidates") or [{}])[0]
    why = c.get("finishReason") or out.get("promptFeedback", {}).get("blockReason", "")
    if why in ("SAFETY", "PROHIBITED_CONTENT", "IMAGE_SAFETY", "BLOCKLIST", "SPII") or not c.get("content", {}).get("parts"): raise Blocked(why)
    return c["content"]["parts"][0]["text"]
def mime_of(d): return "image/png" if d[:4] == b"\x89PNG" else "image/webp" if d[8:12] == b"WEBP" else "image/gif" if d[:3] == b"GIF" else "image/jpeg"
def prep(d):   # shrink to 512px JPEG (a GIF becomes its first frame). Needs Pillow; without it, send as is.
    if Image:
        try:
            im = Image.open(io.BytesIO(d)); im.seek(0); im = im.convert("RGB"); im.thumbnail((512, 512)); b = io.BytesIO(); im.save(b, "JPEG", quality=80)
            return b.getvalue(), "image/jpeg"
        except Exception: pass
    return d, mime_of(d)
def dhash(d):
    """64-bit fingerprint of the picture itself. The same image re-uploaded or resized has almost the same hash."""
    if not Image: return None
    try:
        px = Image.open(io.BytesIO(d)).convert("L").resize((9, 8)).tobytes(); b = 0
        for y in range(8):
            for x in range(8): b = (b << 1) | (px[y * 9 + x] > px[y * 9 + x + 1])
        return b
    except Exception: return None
def fetch_img(x):
    for attempt in range(2):
        try:
            raw = urllib.request.urlopen(urllib.request.Request(x[1], headers=UA), timeout=25).read(8_000_000)
            return x[0], prep(raw), dhash(raw)
        except Exception:
            if attempt == 0:
                time.sleep(0.4)
                continue
            return x[0], None, None
    return x[0], None, None
def gem_group(items):   # items: [(fp, (bytes, mime))], one request for up to GROUP images
    got = list(items)  # prep() already converts GIF → JPEG first frame when Pillow is available
    if not got: return {}
    parts = [{"text": prompt(len(got))}]
    for k, (fp, (d, mt)) in enumerate(got, 1): parts += [{"text": f"Image {k}:"}, {"inline_data": {"mime_type": mt, "data": base64.b64encode(d).decode()}}]
    txt = gem_call(parts).strip(); arr = json.loads(txt if txt.startswith("[") else re.search(r"\[.*\]", txt, re.S).group(0)); res = {}
    for o in arr:
        k = num(o.get("i")) - 1
        if 0 <= k < len(got):
            res[got[k][0]] = finish(o.get("category"), num(o.get("confidence")), [t for t, key in (("blood", "blood"), ("low quality", "low_quality")) if o.get(key)],
                                    str(o.get("reason", ""))[:80], num(o.get("fit"), 50), o.get("minor"), o.get("verdict", "keep"))
    return res
def gem_safe(items):
    try: return gem_group(items)
    except Blocked:   # Google refused: split to find the culprit; a refused single image is skipped
        if len(items) == 1: return {items[0][0]: {"skip": True}}
        mid = len(items) // 2; return {**gem_safe(items[:mid]), **gem_safe(items[mid:])}
    except DailyLimit: _daily[0] = time.time(); return {}
    except Exception as e: print("Google request failed:", e); return {}
def classify_chunk(chunk, metas, hashes, blocker):
    """-> (results by id, picture hashes by id, ids that are look-alikes of pictures already seen)"""
    res, hv, like, live = {}, {}, set(), []
    for fp, url in chunk:
        if url.startswith("demo:"): res[fp] = classify_demo(url)
        else: live.append((fp, metas.get(fp, {}).get("scan") or url))
    if live:
        with ThreadPoolExecutor(8) as ex: got = list(ex.map(fetch_img, live))
        ready = []
        for fp, pk, h in got:
            if pk is None: continue                       # could not download: not checked, so it is not marked as seen
            if h is not None:
                hv[fp] = h
                if blocker and any(bin(h ^ x).count("1") <= 4 for x in hashes): like.add(fp); continue
                hashes.append(h)
            ready.append((fp, pk))
        if ready and GEMINI_KEY:
            with ThreadPoolExecutor(2) as ex:
                for r_ in ex.map(gem_safe, [ready[i:i + GROUP] for i in range(0, len(ready), GROUP)]): res.update(r_)
    return res, hv, like

# ---------- scan job: keep reading Tumblr (new posts first, then deeper) until it has enough good images ----------
jobs = {}
WHYS = ("offstyle", "object", "text", "polished", "safety")
def is_gif(url): return url.lower().split("?")[0].endswith(".gif") or (url.startswith("demo:") and int(url.split(":")[1]) % 7 == 0)
def demo_sources(u, j):
    for _ in range(60):
        yield "feed", [(fp, url, {"rk": "r" + fp, "old": fp, "lane": "feed", "pid": "demo", "root": "demo", "blog": "demo"}) for fp, url in demo_posts(u)]

def note_blog_outcome(j, meta, kind):
    """Track first-page quality per blog. If first ~20 checked are mostly rejects, skip the blog."""
    blog = (meta.get("blog") or "").lower().strip()
    if not blog:
        return
    st = j.setdefault("blog_stats", {}).setdefault(blog, {"checked": 0, "rejected": 0, "kept": 0})
    if kind == "kept":
        st["checked"] += 1
        st["kept"] += 1
    elif kind == "rejected":
        st["checked"] += 1
        st["rejected"] += 1
    # After ~20 judged images, if 7+ rejected → dump the blog (no more pages, no stem)
    if st["checked"] >= 16 and st["rejected"] >= 7 and blog not in j.get("skip_blogs", set()):
        j.setdefault("skip_blogs", set()).add(blog)
        j["log"].append(f"blog {blog}: low quality ({st['rejected']}/{st['checked']} rejected) — skip rest + no stem")

def scan_start(h, s, b, qs):
    u = s["u"]; n = min(100, max(1, int(b.get("n") or 25))); blocker = bool(b.get("blocker", True))
    if LIVE and not GEMINI_KEY: raise ValueError("Add your free Google key (GEMINI_API_KEY) in Render to turn on scanning.")
    if jobs.get(u, {}).get("state") == "running": raise ValueError("A scan is already running.")
    seen_merge(u, b.get("seen") or [])   # the browser re-sends what it remembers, so a wiped server still knows
    cc = b.get("cursor")
    if isinstance(cc, dict) and not kget(u, "cur") and len(json.dumps(cc)) < 60000: kset(u, "cur", cc)   # ...and where it stopped reading Tumblr
    jobs[u] = {"state": "running", "total": n, "done": 0, "scanned": 0, "failed": 0, "like": 0, "pages": 0, "by": {k: 0 for k in WHYS}, "rejected": [], "items": [],
               "marked": [], "dupes": 0, "error": "", "note": "", "src": {}, "log": [], "trace": [], "last_new": None, "expand": [],
               "skip_blogs": set(), "blog_stats": {}}
    threading.Thread(target=scan_run, args=(u, n, blocker), daemon=True).start(); return {"ok": True}
def scan_run(u, n, blocker):
    j = jobs[u]; fit_min = num(kget("_cfg", "fit", 50), 50); metas, got, t0 = {}, set(), time.time()
    seen_set = {r["fp"] for r in q("select fp from seen where u=?", u)}
    hashes = [int(k[1:], 16) for k in seen_set if len(k) == 17 and k[0] == "h"] if Image else []
    cur = kget(u, "cur", {}); err = None; broke = False; _tl.job = j
    def trace(meta, fp, status):
        if len(j["trace"]) < 600: j["trace"].append([meta.get("lane", ""), meta.get("pid", ""), meta.get("root", ""), meta.get("blog", ""), fp[:8], status])
    def mark(fp, meta, hv=None):
        for k in (fp, meta.get("rk"), ("h%016x" % hv) if hv is not None else None):
            if k and k not in seen_set: seen_set.add(k); run("insert or ignore into seen values(?,?)", u, k); j["marked"].append(k)
    try:
        for lane, items in (sources(u, cur, j) if LIVE else demo_sources(u, j)):
            j["pages"] += 1; st = j["src"].setdefault(lane, {"pages": 0, "photos": 0, "new": 0, "kept": 0}); st["pages"] += 1; st["photos"] += len(items)
            chunk = []
            for fp, url, meta in items:
                if is_gif(url) and not Image and not url.startswith("demo:"): continue   # reading a GIF needs Pillow
                if (blocker and (fp in seen_set or meta["rk"] in seen_set or meta["old"] in seen_set)) or fp in got or meta["rk"] in got:
                    j["dupes"] += 1; trace(meta, fp, "seen"); continue
                got.add(fp); got.add(meta["rk"]); chunk.append((fp, url)); metas[fp] = meta
            need = max(0, n - j["done"])
            # tighter near the end so we land closer to the requested count
            room = max(need * 2 + 4, 8) if need > 0 else 0
            chunk = chunk[:max(0, min(room, 2 * n - j["scanned"] - j["failed"]))]
            st["new"] += len(chunk); j["last_new"] = len(chunk)
            if chunk:
                res, hv, like = classify_chunk(chunk, metas, hashes, blocker)
                for fp, url in chunk:
                    meta = metas[fp]
                    if fp in like: mark(fp, meta); j["like"] += 1; trace(meta, fp, "lookalike"); continue
                    r = res.get(fp)
                    if r is None: j["failed"] += 1; trace(meta, fp, "unchecked"); continue   # left unseen so a later scan retries it
                    mark(fp, meta, hv.get(fp)); run("insert or replace into imgs values(?,?)", fp, url); j["scanned"] += 1
                    if r.get("skip") or r.get("minor"): j["by"]["safety"] += 1; trace(meta, fp, "safety"); continue
                    why = r["verdict"] if r["verdict"] != "keep" else ("offstyle" if r["fit"] is not None and r["fit"] < fit_min else None)
                    if why: j["by"][why] += 1; j["rejected"].append({"id": fp, "why": why}); trace(meta, fp, "filtered:" + why); note_blog_outcome(j, meta, "rejected"); continue
                    for k in ("verdict", "minor"): r.pop(k, None)
                    r.update(id=fp, gif=is_gif(url), pid=meta.get("pid", ""), blog=meta.get("blog", "")); j["items"].append(r); j["done"] += 1; st["kept"] += 1; trace(meta, fp, "kept")
                    note_blog_outcome(j, meta, "kept")
                    # Expand only from solid keepers. Track which blogs actually produce keeps.
                    origin = (meta.get("origin") or meta.get("blog") or "").lower().strip()
                    if origin in j.get("skip_blogs", set()):
                        origin = ""  # do not stem from dumped blogs
                    fit = r.get("fit") or 0
                    under = j["done"] < n
                    fit_gate = 65 if under else 72
                    exp_cap = 40 if under else 20
                    blog_keeps = j.setdefault("blog_keeps", {})
                    if origin:
                        blog_keeps[origin] = blog_keeps.get(origin, 0) + 1
                    if origin and not bad_blog_name(origin) and fit >= fit_gate:
                        exp_n = j.setdefault("expand_count", 0)
                        if exp_n < exp_cap:
                            # proven blogs (2+ keeps) go to front of expand list
                            if blog_keeps.get(origin, 0) >= 2:
                                j.setdefault("expand", []).insert(0, origin)
                            else:
                                j.setdefault("expand", []).append(origin)
                            j["expand_count"] = exp_n + 1
            if _daily[0] > t0: j["note"] = "Google's daily free limit is used up. Try again tomorrow."; broke = True; break
            if j["failed"] >= 40 and j["failed"] > j["scanned"] * 0.7: j["note"] = "Google's free limit was reached, so this is a partial result. Try again in a few minutes."; broke = True; break
            # Keep going until we hit the requested keep count (or hard safety limits)
            if j["done"] >= n:
                broke = True; break
            # Only bail early on hard limits, not on "scanned a lot but filtered most"
            if j["pages"] >= 220 or (j["failed"] >= 30 and j["failed"] > j["scanned"] * 0.6):
                broke = True; break
    except urllib.error.HTTPError as e:
        err = ("Tumblr said no. Check the four Tumblr keys in Render." if e.code in (401, 403) else
               "Tumblr rate limit reached. Try again in a few minutes." if e.code == 429 else f"Couldn't read your feed (error {e.code}).")
    except urllib.error.URLError: err = "Couldn't reach your feed. Check the keys and try again."
    except Exception: traceback.print_exc(); err = "The scan failed. Try again."
    finally: kset(u, "cur", cur)
    if err and not (j["scanned"] or j["dupes"] or j["done"]): j["state"] = "error"; j["error"] = err; return
    if err: j["note"] = (j["note"] + " " if j["note"] else "") + err + " Showing what was found."
    if j["done"] < n and not j["note"]:
        photos = sum(x["photos"] for x in j["src"].values())
        j["note"] = (f"Tumblr has nothing more for you right now: {j.get("calls", 0)} Tumblr requests, {photos} pictures checked, {j['dupes']} already seen, {j['like']} look-alikes. Only {j['done']} new keepers were found."
                     if not broke else f"Stopped after {j['pages']} Tumblr pages. Only {j['done']} new keepers were found; scan again to keep going.")
    c = {k: sum(i["cat"] == k for i in j["items"]) for k in ("male", "female", "anime", "uncertain", "other")}
    tc = {t: sum(t in i["tags"] for i in j["items"]) for t in ("blood", "low quality")}
    j["rejected"] = j["rejected"][:120]
    kset(u, "scan", {k: j[k] for k in ("items", "dupes", "by", "rejected", "scanned", "failed", "note", "like", "src")})
    tr = kget(u, "traces", []); tr.append({"t": now(), "n": n, "kept": j["done"], "scanned": j["scanned"], "dupes": j["dupes"], "like": j["like"], "pages": j["pages"], "calls": j.get("calls", 0),
                                         "src": j["src"], "log": j["log"][-60:], "note": j["note"], "items": j["trace"]}); kset(u, "traces", tr[-6:])
    ev(u, "find", f"scanned {j['scanned']}, kept {j['done']}, filtered {sum(j['by'].values())}", counts=c, tagc=tc, dupes=j["dupes"], by=j["by"])
    run("update users set gens=gens+1,seen=? where name=?", now(), u); j["state"] = "done"
def scan_status(h, s, b, qs):
    u = s["u"]; j = jobs.get(u) or kget(u, "scan"); seen = q("select count(*) c from seen where u=?", u)[0]["c"]
    if j is None: j = {"state": "idle", "items": []}
    items = list(j["items"])
    d = {"state": j.get("state", "done"), "total": j.get("total", len(items)), "done": j.get("done", len(items)), "items": items, "dupes": j.get("dupes", 0),
         "like": j.get("like", 0), "calls": j.get("calls", 0), "by": dict(j.get("by", {})), "rejected": list(j.get("rejected", []))[:120], "scanned": j.get("scanned", len(items)),
         "failed": j.get("failed", 0), "src": j.get("src", {}), "note": j.get("note", ""), "error": j.get("error", ""),
         "log": list(j.get("log", []))[-80:], "pages": j.get("pages", 0), "trace": list(j.get("trace", []))[-40:]}
    d["seen"] = seen; d["engine"] = ENGINE if LIVE else "demo"
    if jobs.get(u) and d["state"] == "done": d["marked"] = list(jobs[u].get("marked", [])); d["cursor"] = kget(u, "cur", {})
    return d
def seen_merge(u, ids):
    rows = [(u, x) for x in list(ids)[-20000:] if isinstance(x, str) and re.fullmatch(r"[0-9a-zA-Z]{8,20}", x)]
    if rows:
        with _lock: db.executemany("insert or ignore into seen values(?,?)", rows)
        _dirty[0] = time.time()
    return q("select count(*) c from seen where u=?", u)[0]["c"]
def seen_sync(h, s, b, qs): return {"seen": seen_merge(s["u"], b.get("seen") or [])}
def clear_seen(h, s, b, qs): run("delete from seen where u=?", s["u"]); run("delete from kv where u=? and k=?", s["u"], "cur"); return {"seen": 0}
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
def adm_rules(h, s, b, qs): return {"rules": kget("_cfg", "rules", ""), "fit": kget("_cfg", "fit", 50), "tags": ", ".join(kget("_cfg", "tags", []))}
def adm_rules_put(h, s, b, qs): kset("_cfg", "rules", str(b.get("rules", ""))[:1500]); kset("_cfg", "fit", min(100, max(0, num(b.get("fit"), 50)))); kset("_cfg", "tags", [t.strip().lower().lstrip("#") for t in str(b.get("tags", "")).split(",") if t.strip()][:10]); return {"ok": True}
def feedback_post(h, s, b, qs):
    """Logged-in user marks AI right/wrong. want=keep|reject."""
    if not s: raise ValueError("Please log in.")
    fid = str(b.get("id") or "")[:40]
    want = str(b.get("want") or "").lower()
    if want not in ("keep", "reject"): raise ValueError("want must be keep or reject")
    if not fid: raise ValueError("Missing image id")
    entry = {"id": fid, "want": want, "was": str(b.get("was") or "")[:20],
             "why": str(b.get("why") or "")[:80], "reason": str(b.get("reason") or "")[:120],
             "u": s["u"], "t": now()}
    fb = kget("_cfg", "feedback", [])
    fb.append(entry)
    kset("_cfg", "feedback", fb[-200:])
    ev(s["u"], "feedback", f"marked {want}: {fid[:12]}", want=want)
    return {"ok": True, "n": len(kget("_cfg", "feedback", []))}
def adm_feedback(h, s, b, qs):
    return {"feedback": kget("_cfg", "feedback", [])[-80:], "refs": kget("_cfg", "refs", [])}
def adm_refs_put(h, s, b, qs):
    """Owner sets reference photo list: [{url, note}]."""
    refs = b.get("refs")
    if not isinstance(refs, list): raise ValueError("refs must be a list")
    clean = []
    for r in refs[:120]:
        if not isinstance(r, dict): continue
        url = str(r.get("url") or "").strip()
        if not url.startswith(("http://", "https://", "data:")): continue
        clean.append({"url": url[:400000], "note": str(r.get("note") or "")[:200], "t": r.get("t") or now()})
    kset("_cfg", "refs", clean)
    return {"ok": True, "n": len(clean)}
def adm_improve(h, s, b, qs):
    """Fold recent feedback into owner rules (simple auto-improve)."""
    fb = kget("_cfg", "feedback", [])[-40:]
    if not fb: raise ValueError("No feedback yet. Mark some images first.")
    good = [x for x in fb if x.get("want") == "keep"]
    bad = [x for x in fb if x.get("want") == "reject"]
    lines = []
    if good: lines.append("Prefer keep when similar to recent owner-approved shots (blood, hoods, prop weapons, grain, captivity mood).")
    if bad: lines.append("Reject polished, bright, ordinary selfies, and anything the owner recently marked reject.")
    blob = " ".join(lines)
    oldr = kget("_cfg", "rules", "") or ""
    if blob and blob not in oldr:
        kset("_cfg", "rules", (oldr + " " + blob).strip()[:1500])
    return {"ok": True, "rules": kget("_cfg", "rules", ""), "added": blob}

def adm_clear_feedback(h, s, b, qs):
    kset("_cfg", "feedback", [])
    return {"ok": True, "n": 0}

def adm_export_train(h, s, b, qs):
    """Build a pasteable training pack from rejects + owner corrections.
    Owner copies this and sends it back so the filter can be improved."""
    fb = kget("_cfg", "feedback", [])[-60:]
    scan = kget(s["u"] if s and s.get("u") != "owner" else "owner", "scan", {}) or {}
    # fall back to any recent user scan rejected list stored under owner traces is complex;
    # use global feedback + last scan on this session user if present
    rejected = list((scan or {}).get("rejected") or [])[:40]
    by = dict((scan or {}).get("by") or {})
    rules = (kget("_cfg", "rules", "") or "")[:500]
    good = [x for x in fb if x.get("want") == "keep"]
    bad = [x for x in fb if x.get("want") == "reject"]
    lines = []
    lines.append("=== MORGUE FEED TRAINING PACK ===")
    lines.append("Paste this whole block back to improve the scanner.")
    lines.append("")
    lines.append("--- FILTER COUNTS (last scan) ---")
    if by:
        for k, v in sorted(by.items(), key=lambda kv: -kv[1]):
            lines.append(f"{k}: {v}")
    else:
        lines.append("(no last-scan counts)")
    lines.append("")
    lines.append("--- AI REJECTED (sample) ---")
    if rejected:
        for r in rejected[:30]:
            lines.append(f"id={r.get('id','')} why={r.get('why','')}")
    else:
        lines.append("(none in last scan cache)")
    lines.append("")
    lines.append("--- OWNER CORRECTIONS ---")
    lines.append(f"should-keep (AI was wrong to reject/filter): {len(good)}")
    for g in good[-20:]:
        lines.append(f"KEEP id={g.get('id','')} was={g.get('was','')} why={g.get('why','')} note={g.get('reason','')}")
    lines.append(f"should-reject (AI was wrong to keep): {len(bad)}")
    for b_ in bad[-20:]:
        lines.append(f"REJECT id={b_.get('id','')} was={b_.get('was','')} why={b_.get('why','')} note={b_.get('reason','')}")
    lines.append("")
    lines.append("--- CURRENT EXTRA RULES ---")
    lines.append(rules or "(none)")
    lines.append("")
    lines.append("--- OWNER NOTES (edit before sending) ---")
    lines.append("Too much: ")
    lines.append("Want more of: ")
    lines.append("Never want: ")
    lines.append("=== END PACK ===")
    text = chr(10).join(lines)
    return {"text": text, "n_feedback": len(fb), "n_rejected": len(rejected), "by": by}
def adm_trace(h, s, b, qs):
    u = qs.get("u", ["owner"])[0]; return {"scans": kget(u, "traces", []), "cursor": kget(u, "cur", {})}
def adm_probe(h, s, b, qs):   # asks the real Tumblr API what it will give us, and shows the raw numbers
    if not LIVE: raise ValueError("The Tumblr secrets are not set, so this runs in demo mode.")
    out = {"dashboard_by_offset": {}}
    for off in (0, 100, 200, 240, 260, 300):
        try:
            ps = tumblr_get("user/dashboard", {"limit": 20, "offset": off, "type": "photo", "reblog_info": "true"}).get("posts", [])
            out["dashboard_by_offset"][off] = {"posts": len(ps), "newest_id": ps[0]["id"] if ps else None, "oldest_id": ps[-1]["id"] if ps else None}
        except urllib.error.HTTPError as e: out["dashboard_by_offset"][off] = f"error {e.code}"
    try:
        fl = tumblr_get("user/following", {"limit": 20}); out["following_total"] = fl.get("total_blogs"); bl = [x["name"] for x in fl.get("blogs", [])]
        if bl:
            out["sample_blog"] = bl[0]; out["sample_blog_archive"] = {}
            for off in (0, 60, 200):
                ps = tumblr_get(f"blog/{bl[0]}.tumblr.com/posts/photo", {"limit": 20, "offset": off}).get("posts", [])
                out["sample_blog_archive"][off] = {"posts": len(ps), "ids": [p["id"] for p in ps[:3]]}
    except urllib.error.HTTPError as e: out["following_error"] = f"error {e.code}"
    return out
def adm_keys(h, s, b, qs): return {"keys": [{"key": k["code"], "dur": k["dur"], "off": bool(k["revoked"]), "used": k["used"]} for k in q("select * from keys order by made desc")]}
def adm_newkey(h, s, b, qs):
    dur = b.get("dur") if b.get("dur") in DAYS else "30 days"; c = "-".join("".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ23456789", k=4)) for _ in range(3))
    run("insert into keys(code,dur,made) values(?,?,?)", c, dur, now()); return {"key": c}
def adm_keytoggle(h, s, b, qs): run("update keys set revoked=1-revoked where code=?", str(b.get("key", ""))); return {"ok": True}

ROUTES = {("GET", "/api/me"): me, ("POST", "/api/signup"): signup, ("POST", "/api/login"): login, ("POST", "/api/owner"): owner,
          ("POST", "/api/logout"): logout, ("POST", "/api/scan"): scan_start, ("GET", "/api/scan"): scan_status, ("POST", "/api/clear-seen"): clear_seen, ("POST", "/api/seen"): seen_sync,
          ("GET", "/api/state"): state_get, ("PUT", "/api/state"): state_put, ("POST", "/api/event"): event, ("POST", "/api/dl"): dl,
          ("POST", "/api/feedback"): feedback_post,
          ("GET", "/api/admin/overview"): adm_overview, ("POST", "/api/admin/user"): adm_user, ("POST", "/api/admin/seed"): adm_seed,
          ("GET", "/api/admin/keys"): adm_keys, ("GET", "/api/admin/trace"): adm_trace, ("POST", "/api/admin/probe"): adm_probe,
          ("GET", "/api/admin/rules"): adm_rules, ("PUT", "/api/admin/rules"): adm_rules_put,
          ("GET", "/api/admin/feedback"): adm_feedback, ("PUT", "/api/admin/refs"): adm_refs_put, ("POST", "/api/admin/improve"): adm_improve, ("GET", "/api/admin/export-train"): adm_export_train, ("POST", "/api/admin/clear-feedback"): adm_clear_feedback,
          ("POST", "/api/admin/newkey"): adm_newkey, ("POST", "/api/admin/keytoggle"): adm_keytoggle}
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
                if n > 2000000: return self.err(413, "Too big")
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
    if BK_TOKEN and BK_REPO: threading.Thread(target=backup_loop, daemon=True).start(); signal.signal(signal.SIGTERM, on_term)
    print("Backup:", "on" if BK_TOKEN and BK_REPO else "off (data resets when the free host sleeps)")
    print("Feed:", "LIVE" if LIVE else "DEMO (add the Tumblr secrets to go live)", "| Scanner:", ENGINE, "| Port:", port)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
