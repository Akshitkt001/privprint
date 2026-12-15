import hashlib, io, os, secrets, shutil, time
import fitz, pyotp, qrcode, redis
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

R = redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
BASE = os.environ["BASE_URL"].rstrip("/")
DATA = os.environ.get("DATA_DIR", "/tmp/privprint")
NOSTORE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"}
app = FastAPI(docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["https://localhost", "capacitor://localhost", "http://localhost"],
                   allow_methods=["*"], allow_headers=["*"])

H = lambda s: hashlib.sha256(s.encode()).hexdigest()
alive = lambda did: R.exists(f"k:{did}") == 1


def ev(did, name):
    R.rpush(f"ev:{did}", f"{int(time.time())}:{name}")
    R.expire(f"ev:{did}", 86400)


def destroy(did, why="destroyed"):
    R.delete(f"k:{did}", f"s:{did}")
    shutil.rmtree(f"{DATA}/{did}", ignore_errors=True)
    ev(did, why)


def own(did, tok):
    m = R.hgetall(f"d:{did}")
    if not m or not tok or not secrets.compare_digest(H(tok), m["oh"]):
        raise HTTPException(403)
    return m


def sess(sid):
    s = R.hgetall(f"ss:{sid}")
    if not s or not alive(s["d"]):
        raise HTTPException(410, "expired")
    return s


@app.post("/api/docs")
async def upload(file: UploadFile = File(...), ttl: int = Form(900), mode: str = Form("temp"),
                 rot: int = Form(300), digits: int = Form(6), max_prints: int = Form(1)):
    raw = await file.read()
    if len(raw) > 15_000_000:
        raise HTTPException(413, "File too large")
    ext = (file.filename or "doc.pdf").rsplit(".", 1)[-1].lower()
    # rasterising every page is the sanitising step: scripts, macros, metadata and
    # embedded files cannot survive being turned into plain PNG pixels
    try:
        src = fitz.open(stream=raw, filetype=ext)
        pngs = [p.get_pixmap(dpi=150).tobytes("png") for p in list(src)[:20]]
    except Exception:
        raise HTTPException(400, "Could not read that file")
    ttl, rot = max(60, min(ttl, 86400)), max(30, min(rot, 3600))
    digits = 8 if digits == 8 else 6
    ex = ttl if mode == "temp" else None
    did, owner, pt = secrets.token_urlsafe(9), secrets.token_urlsafe(24), secrets.token_urlsafe(16)
    key = AESGCM.generate_key(256)
    os.makedirs(f"{DATA}/{did}")
    for i, png in enumerate(pngs):
        nonce = os.urandom(12)
        with open(f"{DATA}/{did}/{i}", "wb") as f:
            f.write(nonce + AESGCM(key).encrypt(nonce, png, None))
    p = R.pipeline()
    p.set(f"k:{did}", key.hex(), ex=ex)
    p.set(f"s:{did}", pyotp.random_base32(), ex=ex)
    p.hset(f"d:{did}", mapping=dict(oh=H(owner), pt=pt, pages=len(pngs), mode=mode, rot=rot,
                                     digits=digits, maxp=max_prints, prints=0,
                                     name=file.filename or "document"))
    if ex:
        p.expire(f"d:{did}", ex + 86400)
    p.execute()
    ev(did, "sent")
    return dict(id=did, owner=owner, pages=len(pngs))


@app.get("/api/docs/{did}")
def status(did: str, x_owner: str = Header("")):
    m = own(did, x_owner)
    out = dict(alive=alive(did), mode=m["mode"],
               events=[e.split(":", 1) for e in R.lrange(f"ev:{did}", 0, -1)])
    if out["alive"]:
        iv = int(m["rot"])
        t = pyotp.TOTP(R.get(f"s:{did}"), digits=int(m["digits"]), interval=iv)
        out.update(code=t.now(), left=iv - int(time.time()) % iv, rot=iv, ttl=R.ttl(f"k:{did}"))
    return out


@app.post("/api/docs/{did}/revoke")
def revoke(did: str, x_owner: str = Header("")):
    own(did, x_owner)
    destroy(did, "revoked")
    return {"ok": True}


@app.get("/api/docs/{did}/launcher.pdf")
def launcher(did: str, x_owner: str = Header("")):
    m = own(did, x_owner)
    if not alive(did):
        raise HTTPException(410)
    print_link, code_link = f"{BASE}/v/{did}#{m['pt']}", f"{BASE}/v/{did}"
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica-Bold", 24)
    c.drawString(50, 780, "PrivPrint Secure Document")
    c.setFont("Helvetica", 11)
    c.drawString(50, 755, "This PDF is only a cover sheet. The real document never leaves the secure viewer")
    c.drawString(50, 740, "and disappears after printing or when the timer runs out.")
    for y, label, link in ((650, "1. Open in Secure Browser & Print  (print shops)", print_link),
                           (380, "2. Unlock with Dynamic App Password  (friends)", code_link)):
        c.setFillColorRGB(.15, .39, .92)
        c.roundRect(50, y, 495, 60, 8, fill=1, stroke=0)
        c.setFillColorRGB(1, 1, 1)
        c.setFont("Helvetica-Bold", 15)
        c.drawString(70, y + 23, label)
        c.linkURL(link, (50, y, 545, y + 60))
    qr = ImageReader(qrcode.make(print_link).convert("RGB"))
    c.drawImage(qr, 50, 490, 140, 140)
    c.setFillColorRGB(.2, .2, .2)
    c.setFont("Helvetica", 11)
    c.drawString(205, 580, "Scan with the shop computer's phone, or tap the blue button above.")
    c.drawString(205, 563, "It opens in the browser. Nothing is downloaded.")
    c.drawString(50, 345, "Ask the sender for the 6 or 8 digit code shown in their PrivPrint app,")
    c.drawString(50, 330, "open the link above and type it in. The code changes every few minutes.")
    c.save()
    return Response(buf.getvalue(), media_type="application/pdf", headers=NOSTORE)


class OpenReq(BaseModel):
    ptok: str = ""
    code: str = ""


@app.post("/api/docs/{did}/open")
def open_doc(did: str, body: OpenReq, request: Request):
    m = R.hgetall(f"d:{did}")
    if not m or not alive(did):
        raise HTTPException(410, "expired")
    ok = bool(body.ptok) and secrets.compare_digest(body.ptok, m["pt"])
    if not ok and body.code:
        if R.incr(f"f:{did}") > 8:
            destroy(did, "locked")
            raise HTTPException(410, "expired")
        R.expire(f"f:{did}", 600)
        t = pyotp.TOTP(R.get(f"s:{did}"), digits=int(m["digits"]), interval=int(m["rot"]))
        ok = t.verify(body.code, valid_window=1)
    if not ok:
        raise HTTPException(403)
    sid = secrets.token_urlsafe(24)
    ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or request.client.host
    R.hset(f"ss:{sid}", mapping=dict(d=did, ip=ip))
    R.expire(f"ss:{sid}", 900)
    ev(did, "opened")
    return dict(sid=sid, pages=int(m["pages"]), ip=ip, mode=m["mode"], left=R.ttl(f"k:{did}"),
                ts=time.strftime("%d-%b-%Y %H:%M", time.gmtime()) + " UTC")


@app.get("/api/s/{sid}/p/{n}")
def page(sid: str, n: int):
    s = sess(sid)
    key = bytes.fromhex(R.get(f"k:{s['d']}") or "")
    try:
        with open(f"{DATA}/{s['d']}/{n}", "rb") as f:
            blob = f.read()
    except OSError:
        raise HTTPException(404)
    return Response(AESGCM(key).decrypt(blob[:12], blob[12:], None), media_type="image/png", headers=NOSTORE)


@app.post("/api/s/{sid}/printed")
def printed(sid: str):
    d = sess(sid)["d"]
    m = R.hgetall(f"d:{d}")
    n = R.hincrby(f"d:{d}", "prints", 1)
    ev(d, f"printed{n}")
    if m["mode"] == "temp" and n >= int(m["maxp"]):
        destroy(d)
    return {"ok": True}


@app.get("/v/{did}")
def viewer(did: str):
    return FileResponse("static/viewer.html", headers=NOSTORE)


@app.get("/app")
def mobile():
    return FileResponse("static/app.html")
