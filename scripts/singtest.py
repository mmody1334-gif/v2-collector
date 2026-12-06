"""
اختبار حقيقي لبروتوكولات UDP (Hysteria2 و TUIC) عبر sing-box — Xray مبيدعمهمش في النسخة المثبتة.
بيرجّع نفس النتيجة: c.ms / c.cc / c.exit_ip للشغال.
"""
import asyncio
import json
import os
import subprocess
import tempfile
import time
import urllib.parse

import realtest

BATCH = 150
MAX_SECONDS = 25 * 60


def _truthy(v):
    return str(v).lower() in ("1", "true")


def to_outbound(c):
    sp = urllib.parse.urlsplit(c.raw)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(sp.query, keep_blank_values=True).items()}
    ui = urllib.parse.unquote(sp.netloc.rsplit("@", 1)[0]) if "@" in sp.netloc else ""
    if not ui:
        raise ValueError("no auth")
    tls = {"enabled": True, "server_name": q.get("sni") or q.get("peer") or c.host,
           "insecure": _truthy(q.get("insecure")) or _truthy(q.get("allowInsecure")) or _truthy(q.get("allow_insecure")),
           "alpn": [a for a in (q.get("alpn") or "h3").split(",") if a]}
    if c.proto == "hysteria2":
        ob = {"type": "hysteria2", "server": c.ip, "server_port": c.port, "password": ui, "tls": tls}
        if q.get("obfs") == "salamander" and q.get("obfs-password"):
            ob["obfs"] = {"type": "salamander", "password": q["obfs-password"]}
        return ob
    if c.proto == "tuic":
        uuid, _, pw = ui.partition(":")
        return {"type": "tuic", "server": c.ip, "server_port": c.port, "uuid": uuid, "password": pw,
                "udp_relay_mode": q.get("udp_relay_mode") or "native", "tls": tls}
    raise ValueError("proto")


def build(items):
    inb, outb, rules = [], [], []
    for i, (_, ob) in enumerate(items):
        inb.append({"type": "socks", "tag": f"in{i}", "listen": "127.0.0.1", "listen_port": realtest.BASE_PORT + i})
        ob = dict(ob)
        ob["tag"] = f"out{i}"
        outb.append(ob)
        rules.append({"inbound": [f"in{i}"], "outbound": f"out{i}"})
    outb.append({"type": "direct", "tag": "direct"})
    return {"log": {"level": "fatal"}, "inbounds": inb, "outbounds": outb,
            "route": {"rules": rules, "final": "direct"}}


def _check(sb, items):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(build(items), f)
    try:
        r = subprocess.run([sb, "check", "-c", path], capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(path)
    return r.returncode == 0, (r.stdout + r.stderr)[-300:]


def _valid(sb, items, diag):
    if not items:
        return []
    ok, msg = _check(sb, items)
    if ok:
        return items
    if len(items) == 1:
        diag["config_errors"] += 1
        if len(diag["samples"]) < 4:
            diag["samples"].append(msg)
        return []
    m = len(items) // 2
    return _valid(sb, items[:m], diag) + _valid(sb, items[m:], diag)


def real_test(sb, configs, log=print):
    diag = {"convert_errors": 0, "config_errors": 0, "samples": [], "tested": 0, "ok": 0}
    items = []
    for idx, c in enumerate(configs):
        try:
            items.append((idx, to_outbound(c)))
        except Exception:
            diag["convert_errors"] += 1
    diag["tested"] = len(items)
    t0 = time.time()
    for b in range(0, len(items), BATCH):
        if time.time() - t0 > MAX_SECONDS:
            log("   ⏱ sing-box: وصلنا للحد الأقصى للوقت")
            break
        batch = _valid(sb, items[b:b + BATCH], diag)
        if not batch:
            continue
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(build(batch), f)
        proc = subprocess.Popen([sb, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(2)
            res = asyncio.run(realtest._probe_all(len(batch)))
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except Exception:
                proc.kill()
            os.unlink(path)
        n = 0
        for i, r in enumerate(res):
            if r:
                ms, loc, ip = r
                c = configs[batch[i][0]]
                c.ms, c.cc, c.exit_ip = ms, (loc or "").upper() or None, ip
                n += 1
        diag["ok"] += n
        log(f"   sing-box دفعة {b // BATCH + 1}: {n}/{len(batch)} شغال")
    return diag
