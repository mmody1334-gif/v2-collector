#!/usr/bin/env python3
"""
Mexico fallback — بروكسيات مكسيكية حقيقية (SOCKS5 / HTTP) لما مفيش سيرفر V2Ray شغال بخروج مكسيكي.
بيجمع بروكسيات مجانية من قوايم عامة، يفلتر اللي الـ IP بتاعها مكسيكي، يجرّبها فعليًا (HTTPS عبر البروكسي،
والدولة من cloudflare trace) مرتين، ويكتب out/country/MX.txt كمصفوفة JSON من كونفيجات Xray كاملة
(التطبيق بيستوردها كـ Custom config من غير تحديث). وبيضيف مدخل MX في data.json.
لو الجولة الرئيسية لقت سيرفرات MX حقيقية مش بيعمل حاجة.
"""
import argparse, concurrent.futures as cf, json, os, re, subprocess, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mmdb  # noqa: E402

R = "https://raw.githubusercontent.com/"
SOCKS_SRC = [
    R + "TheSpeedX/PROXY-List/master/socks5.txt", R + "hookzof/socks5_list/master/proxy.txt",
    R + "proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
    R + "monosans/proxy-list/main/proxies/socks5.txt", R + "zloi-user/hideip.me/main/socks5.txt",
    R + "ALIILAPRO/Proxy/main/socks5.txt", R + "MuRongPIG/Proxy-Master/main/socks5.txt",
    R + "proxy4parsing/proxy-list/main/socks5.txt",
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=MX",
]
HTTP_SRC = [
    R + "TheSpeedX/PROXY-List/master/http.txt", R + "proxifly/free-proxy-list/main/proxies/countries/MX/data.txt",
    R + "proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    R + "monosans/proxy-list/main/proxies/http.txt", R + "zloi-user/hideip.me/main/http.txt",
    R + "ALIILAPRO/Proxy/main/http.txt", R + "MuRongPIG/Proxy-Master/main/http.txt",
    R + "ErcinDedeoglu/proxies/main/proxies/http.txt", R + "ErcinDedeoglu/proxies/main/proxies/https.txt",
    R + "clarketm/proxy-list/master/proxy-list-raw.txt", R + "sunny9577/proxy-scraper/master/generated/http_proxies.txt",
    R + "mmpx12/proxy-list/master/http.txt", R + "jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
    R + "jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt", R + "proxy4parsing/proxy-list/main/http.txt",
    R + "Anonym0usWork1221/Free-Proxies/main/proxy_files/http_proxies.txt",
    "https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=MX&ssl=all",
]
# مصادر بتفلتر بالدولة من عندها (المسبار بيتأكد من الخروج بعدين)
API_SRC = [
    "https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&country=MX",
    "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&country=mx&proxy_format=protocolipport&format=text",
]
PAIR = re.compile(r"(\d+\.\d+\.\d+\.\d+):(\d{2,5})")
MAX_KEEP = 20


def log(*a):
    print(*a, flush=True)


def gather(srcs, geo):
    out = set()
    for s in srcs:
        try:
            t = urllib.request.urlopen(urllib.request.Request(s, headers={"User-Agent": "v2-collector/1.0"}), timeout=30).read().decode("utf8", "ignore")
        except Exception:
            continue
        for ip, p in PAIR.findall(t):
            if geo.country(ip) == "MX":
                out.add((ip, int(p)))
    return out


def gather_api():
    socks, http = set(), set()
    for s in API_SRC:
        try:
            t = urllib.request.urlopen(urllib.request.Request(s, headers={"User-Agent": "v2-collector/1.0"}), timeout=30).read().decode("utf8", "ignore")
        except Exception:
            continue
        if t.lstrip().startswith("{"):
            try:
                for x in json.loads(t)["data"]:
                    pr = x.get("protocols") or []
                    (socks if any(q.startswith("socks5") for q in pr) else http).add((x["ip"], int(x["port"])))
            except Exception:
                pass
        else:
            for m in re.finditer(r"(socks5|socks4|http|https)://(\d+\.\d+\.\d+\.\d+):(\d+)", t):
                if m.group(1) == "socks5":
                    socks.add((m.group(2), int(m.group(3))))
                elif m.group(1) in ("http", "https"):
                    http.add((m.group(2), int(m.group(3))))
    return socks, http


def probe(args):
    kind, ip, port = args
    flag = ["--socks5-hostname", f"{ip}:{port}"] if kind == "socks" else ["-x", f"http://{ip}:{port}"]
    best = None
    for _ in range(2):
        t0 = time.time()
        try:
            o = subprocess.run(["curl", "-s", "-m", "6", *flag, "https://www.cloudflare.com/cdn-cgi/trace"],
                               capture_output=True, text=True, timeout=8).stdout
        except Exception:
            return None
        if "loc=MX" not in o:
            return None
        ms = int((time.time() - t0) * 1000)
        best = ms if best is None else min(best, ms)
    # اختبار سرعة: تحميل 150KB لازم يخلص في 10 ثواني
    t0 = time.time()
    try:
        r = subprocess.run(["curl", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{size_download}", *flag,
                            "https://speed.cloudflare.com/__down?bytes=150000"], capture_output=True, text=True, timeout=12)
        if int(r.stdout or 0) < 150000:
            return None
    except Exception:
        return None
    return {"kind": kind, "ip": ip, "port": port, "ms": int((time.time() - t0) * 1000)}


def xray_config(remark, kind, ip, port):
    if kind == "socks":
        out = {"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": ip, "port": port}]}}
    else:
        out = {"tag": "proxy", "protocol": "http", "settings": {"servers": [{"address": ip, "port": port}]}}
    return {
        "remarks": remark,
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
                      "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False}}],
        "outbounds": [out, {"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}}],
        "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mmdb", default="Country.mmdb")
    ap.add_argument("--out", default="out")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    dpath = os.path.join(a.out, "data.json")
    data = json.load(open(dpath, encoding="utf-8")) if os.path.exists(dpath) else None
    if data and not a.force:
        mx = [c for c in data.get("countries", []) if c["code"] == "MX"]
        if mx and mx[0].get("count", 0) >= 3:
            log("MX: الجولة الرئيسية لقت سيرفرات حقيقية، تخطي")
            return
    geo = mmdb.Reader(a.mmdb)
    socks = gather(SOCKS_SRC, geo)
    http = gather(HTTP_SRC, geo)
    a_s, a_h = gather_api()
    socks |= a_s
    http |= a_h
    jobs = [("socks", ip, p) for ip, p in socks] + [("http", ip, p) for ip, p in http if (ip, p) not in socks]
    log(f"MX مرشحين: {len(jobs)} (socks {len(socks)}, http {len(http)})")
    ok = []
    with cf.ThreadPoolExecutor(150) as ex:
        for r in ex.map(probe, jobs):
            if r:
                ok.append(r)
    # نفس الـ IP:port لو شغال socks و http، خلي socks
    seen, uniq = set(), []
    for r in sorted(ok, key=lambda r: (r["kind"] != "socks", r["ms"])):
        if (r["ip"], r["port"]) in seen:
            continue
        seen.add((r["ip"], r["port"])); uniq.append(r)
    uniq.sort(key=lambda r: r["ms"])
    uniq = uniq[:MAX_KEEP]
    log(f"MX شغال: {len(uniq)}")
    if not uniq:
        return
    cfgs = [xray_config(f"🇲🇽 MX {i} | {r['ms']}ms | {r['kind']}-proxy", r["kind"], r["ip"], r["port"])
            for i, r in enumerate(uniq, 1)]
    os.makedirs(os.path.join(a.out, "country"), exist_ok=True)
    with open(os.path.join(a.out, "country", "MX.txt"), "w", encoding="utf-8") as f:
        json.dump(cfgs, f, ensure_ascii=False, indent=1)
    if data is not None:
        ms = [r["ms"] for r in uniq]
        data["countries"] = [c for c in data["countries"] if c["code"] != "MX"]
        data["countries"].append({"code": "MX", "flag": "🇲🇽", "count": len(uniq), "total": len(uniq), "best": min(ms),
                                  "avg": int(sum(ms) / len(ms)), "clean": 0, "tg": 0,
                                  "protocols": sorted({r["kind"] for r in uniq})})
        data["countries"].sort(key=lambda x: (x["code"] == "XX", x["best"]))
        data["stats"]["countries"] = len([c for c in data["countries"] if c["code"] != "XX"])
        data["mx_fallback"] = {"updated": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), "count": len(uniq)}
        with open(dpath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
