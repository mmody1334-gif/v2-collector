#!/usr/bin/env python3
"""
Telegram Proxy — بيجمع بروكسيات MTProto المجانية، يختبر كل واحد كذا مرة على فترات
عشان يعرف الأسرع والأثبت، ويطلع أحسن عدد محدد في tgproxy.json لتاب «Telegram Proxy» في التطبيق.

Usage:
  python scripts/tgproxy.py --sources tgproxy-sources.txt --mmdb Country.mmdb --out out
"""
import argparse
import asyncio
import concurrent.futures
import html
import ipaddress
import json
import os
import re
import socket
import statistics
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mmdb  # noqa: E402

# ---- limits (عدّلها براحتك) ----
TOP_LIMIT = 40            # عدد البروكسيات اللي بتتنشر للتطبيق
MAX_CANDIDATES = 4000     # أقصى عدد بيتختبر
ROUNDS = 5                # عدد مرات الاختبار لكل بروكسي
ROUND_GAP = 15            # ثواني بين كل جولة والتانية (عشان نقيس الثبات مش لحظة واحدة)
TCP_TIMEOUT = 3.0
HOLD_SEC = 1.2            # بروكسي MTProto الحقيقي بيستنى الهاندشيك ومش بيقفل الاتصال فورًا
MIN_OK = 4                # لازم ينجح في 4 من 5 على الأقل
MAX_MS = 1500
CONCURRENCY = 300

LINK_RE = re.compile(r"(?:tg://proxy|https?://(?:t|telegram)\.me/proxy)\?[^\s\"'<>`]+", re.I)
SECRET_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|(?:dd|DD)[0-9a-fA-F]{32}|(?:ee|EE)[0-9a-fA-F]{34,}|[A-Za-z0-9_\-+/=]{22,})$")


def log(*a):
    print(*a, flush=True)


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 v2-collector/1.0"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return r.read(20 * 1024 * 1024).decode("utf-8", "ignore")


def read_sources(path):
    with open(path, encoding="utf-8") as f:
        return [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]


def parse_link(link):
    link = html.unescape(link).rstrip(".,;)")
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
    server = (q.get("server") or [""])[0].strip().strip("[]")
    port = (q.get("port") or [""])[0].strip()
    secret = (q.get("secret") or [""])[0].strip()
    if not server or not port.isdigit() or not SECRET_RE.match(secret):
        return None
    port = int(port)
    if not 0 < port < 65536:
        return None
    return server.lower(), port, secret


def parse_json(text):
    """مصادر JSON زي mtpro.xyz: [{host, port, secret}, ...]"""
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    if isinstance(data, dict):
        data = data.get("data") or data.get("proxies") or []
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        host = row.get("host") or row.get("server") or row.get("ip")
        port, secret = str(row.get("port", "")), str(row.get("secret", ""))
        if host and port.isdigit() and SECRET_RE.match(secret):
            out.append((str(host).lower(), int(port), secret))
    return out


def collect(urls):
    found, stats = [], {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(fetch, u): u for u in urls}
        for fut in concurrent.futures.as_completed(futs):
            u = futs[fut]
            try:
                text = fut.result()
                items = [p for p in (parse_link(l) for l in LINK_RE.findall(text)) if p]
                if not items and text.lstrip()[:1] in "[{":
                    items = parse_json(text)
                found.extend((u, p) for p in items)
                stats[u] = len(items)
                log(f"  ✓ {len(items):5d}  {u}")
            except Exception as e:
                stats[u] = 0
                log(f"  ✗ {u}: {e}")
    return found, stats


def bad_ip(ip):
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_unspecified or a.is_reserved or a.is_multicast or a.is_link_local


async def resolve_all(hosts):
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(150)
    out = {}

    async def one(h):
        try:
            ipaddress.ip_address(h)
            out[h] = h
            return
        except ValueError:
            pass
        async with sem:
            try:
                res = await asyncio.wait_for(loop.getaddrinfo(h, None, type=socket.SOCK_STREAM), 6)
                ips = [r[4][0] for r in res]
                out[h] = ([i for i in ips if ":" not in i] or ips)[0]
            except Exception:
                pass

    await asyncio.gather(*(one(h) for h in hosts))
    return out


async def probe(ip, port, hold):
    """زمن الاتصال بالـ ms، أو None لو فشل أو السيرفر قفل الاتصال فورًا."""
    t0 = time.perf_counter()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), TCP_TIMEOUT)
    except Exception:
        return None
    ms = (time.perf_counter() - t0) * 1000
    ok = True
    if hold:
        try:
            data = await asyncio.wait_for(r.read(1), HOLD_SEC)
            ok = data != b""  # EOF فوري = مش بروكسي شغال
        except asyncio.TimeoutError:
            pass
        except Exception:
            ok = False
    w.close()
    try:
        await asyncio.wait_for(w.wait_closed(), 1)
    except Exception:
        pass
    return ms if ok else None


async def run_round(targets, hold):
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(t):
        async with sem:
            return t, await probe(t[0], t[1], hold)

    return dict(await asyncio.gather(*(one(t) for t in targets)))


def flag(cc):
    if not cc or len(cc) != 2 or not cc.isalpha() or cc.upper() == "XX":
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default="tgproxy-sources.txt")
    ap.add_argument("--mmdb", default="Country.mmdb")
    ap.add_argument("--out", default="out")
    ap.add_argument("--rounds", type=int, default=ROUNDS)
    ap.add_argument("--gap", type=int, default=ROUND_GAP)
    args = ap.parse_args()
    t_start = time.time()

    log("① تحميل مصادر بروكسيات تليجرام…")
    found, src_stats = collect(read_sources(args.sources))

    uniq, seen = [], set()
    for src, (host, port, secret) in found:
        key = (host, port, secret.lower())
        if key not in seen:
            seen.add(key)
            uniq.append((host, port, secret))
    uniq = uniq[:MAX_CANDIDATES]
    log(f"   {len(found)} لينك → {len(uniq)} بروكسي فريد")

    log("② DNS…")
    ips = asyncio.run(resolve_all({h for h, _, _ in uniq}))
    cands = []
    for host, port, secret in uniq:
        ip = ips.get(host)
        if ip and not bad_ip(ip):
            cands.append((host, port, secret, ip))

    # نختبر كل (ip, port) مرة واحدة حتى لو عليه كذا secret
    targets = sorted({(c[3], c[1]) for c in cands})
    log(f"③ اختبار {len(targets)} عنوان × {args.rounds} جولات…")
    samples = {t: [] for t in targets}
    for i in range(args.rounds):
        res = asyncio.run(run_round(targets, hold=(i == 0)))
        alive = 0
        for t, ms in res.items():
            samples[t].append(ms)
            alive += ms is not None
        log(f"   جولة {i + 1}: {alive} شغال")
        # بعد أول جولة نكمل بس على اللي نجح فيها — توفير وقت
        if i == 0:
            targets = [t for t in targets if res[t] is not None]
        if i < args.rounds - 1:
            time.sleep(args.gap)

    need = max(1, min(MIN_OK, args.rounds - 1))
    geo = mmdb.Reader(args.mmdb) if os.path.exists(args.mmdb) else None
    scored = []
    used_addr = set()
    for host, port, secret, ip in cands:
        s = samples.get((ip, port)) or []
        ok = [m for m in s if m is not None]
        if len(ok) < need:
            continue
        med = statistics.median(ok)
        if med > MAX_MS:
            continue
        jitter = statistics.pstdev(ok) if len(ok) > 1 else 0.0
        stability = len(ok) / len(s)
        # الترتيب: البينج + التذبذب + عقوبة على أي جولة فشلت
        score = med + 1.5 * jitter + (1 - stability) * 600
        # fake-TLS (ee) أصعب في الحجب — ميزة بسيطة
        if secret[:2].lower() == "ee":
            score -= 30
        cc = (geo.country(ip) if geo else None) or "XX"
        scored.append({
            "server": host, "port": port, "secret": secret, "ip": ip,
            "cc": cc, "flag": flag(cc), "ms": int(med), "jitter": int(jitter),
            "ok": len(ok), "rounds": len(s),
            "type": "faketls" if secret[:2].lower() == "ee" else ("secure" if secret[:2].lower() == "dd" else "classic"),
            "_score": score,
        })
    scored.sort(key=lambda x: x["_score"])

    top = []
    for p in scored:
        # عنوان واحد = بروكسي واحد في القايمة (متكررش نفس السيرفر بـ secrets مختلفة)
        if (p["ip"], p["port"]) in used_addr:
            continue
        used_addr.add((p["ip"], p["port"]))
        p.pop("_score")
        p.pop("ip")
        q = urllib.parse.urlencode({"server": p["server"], "port": p["port"], "secret": p["secret"]})
        p["link"] = "tg://proxy?" + q
        top.append(p)
        if len(top) >= TOP_LIMIT:
            break

    os.makedirs(args.out, exist_ok=True)
    data = {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_sec": int(time.time() - t_start),
        "stats": {"raw": len(found), "unique": len(uniq), "stable": len(scored), "published": len(top)},
        "proxies": top,
        "sources": src_stats,
    }
    with open(os.path.join(args.out, "tgproxy.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    with open(os.path.join(args.out, "tgproxy.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join("https://t.me/proxy?" + p["link"].split("?", 1)[1] for p in top))
    log(f"✔ {len(top)} بروكسي تليجرام منشور (من {len(scored)} ثابت) في {data['duration_sec']} ثانية")


if __name__ == "__main__":
    main()
