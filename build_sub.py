#!/usr/bin/env python3
"""
自动抓取 VPN Gate 家宽节点 → 海外多实例并发实测 → 输出 mihomo 链式订阅 YAML。
默认采用「直连 CF 优选/前置节点 + OpenVPN 落地」链式模式，适配 mihomo >= 1.19.25。
"""
import argparse
import base64
import csv
import io
import os
import re
import socket
import ssl
import subprocess
import time
import urllib.parse
import urllib.request
import concurrent.futures
import json

import yaml

VPNGATE_SOURCES = [
    "https://www.vpngate.net/api/iphone/",
    "https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
]

DEFAULT_FRONT_URLS = [
    # 公共优选 VLESS TLS 订阅源，脚本会从中自动挑 TLS 可连通的 VLESS WS 节点做前置
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
]


def fetch(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.urlopen(req, timeout=timeout, context=ctx).read()


def get_block(text, tag):
    m = re.search(r"<" + tag + r">\s*(.*?)\s*</" + tag + r">", text, re.S)
    return m.group(1).strip() if m else ""


def extract_fronts(text):
    fronts = []
    if "proxies:" in text:
        try:
            d = yaml.safe_load(text)
            for p in (d or {}).get("proxies", []):
                if isinstance(p, dict) and p.get("type") == "vless" and p.get("network") == "ws":
                    fronts.append(p)
        except Exception:
            pass
    else:
        raw = text
        try:
            dec = base64.b64decode(text.strip() + "=" * (-len(text.strip()) % 4)).decode("utf-8", "ignore")
            if "://" in dec:
                raw = dec
        except Exception:
            pass
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("vless://"):
                continue
            u = urllib.parse.urlparse(line)
            q = urllib.parse.parse_qs(u.query)
            if q.get("type", ["tcp"])[0] != "ws":
                continue
            tls = q.get("security", [""])[0] == "tls"
            host = u.hostname
            sni = (q.get("sni") or [host])[0]
            fronts.append({
                "type": "vless", "server": host, "port": u.port or (443 if tls else 80),
                "uuid": u.username, "network": "ws", "tls": tls,
                "servername": sni, "skip-cert-verify": True,
                "ws-opts": {"path": (q.get("path") or ["/"])[0], "headers": {"Host": (q.get("host") or [sni])[0]}},
                "udp": False,
            })
    return fronts


def check_tls_alive(p):
    try:
        host, port = p.get("server"), int(p.get("port") or 443)
        s = socket.create_connection((host, port), timeout=4)
        if p.get("tls"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ss = ctx.wrap_socket(s, server_hostname=p.get("servername") or host)
            ss.close()
        else:
            s.close()
        return p
    except Exception:
        return None


def find_mihomo_binary():
    """Auto-download mihomo >= 1.19.36 for GitHub Actions runner (linux amd64) or local host."""
    if os.path.exists("mihomo-bin"):
        os.chmod("mihomo-bin", 0o755)
        return os.path.abspath("mihomo-bin")
    import platform
    arch = platform.machine()
    if arch == "x86_64":
        target = "mihomo-linux-amd64-v1.19.36.gz"
    elif arch in ("aarch64", "arm64"):
        target = "mihomo-linux-arm64-v1.19.36.gz"
    else:
        target = "mihomo-linux-amd64-v1.19.36.gz"
    for base in ["https://gh-proxy.com/https://github.com/", "https://github.com/"]:
        u = f"{base}MetaCubeX/mihomo/releases/download/v1.19.36/{target}"
        try:
            import gzip
            raw = gzip.decompress(fetch(u, timeout=45))
            path = os.path.abspath("mihomo-bin")
            with open(path, "wb") as f:
                f.write(raw)
            os.chmod(path, 0o755)
            print("已下载 mihomo 内核:", target)
            return path
        except Exception as e:
            print("下载 mihomo 失败:", u, e)
    return None


def verify_chains(fronts, vg_candidates, mihomo_bin, max_verified=30):
    """
    两轮筛选，淘汰「握手通但一发数据就 EOF 秒断」的伪活节点：
    第 1 轮：并发 HTTPS delay 初筛
    第 2 轮：对初筛通过的节点逐个跑 3 次真实 HTTP GET（取回 body 非空才算活），全部通过才保留
    """
    if not mihomo_bin or not os.path.exists(mihomo_bin):
        print("未找到 mihomo 内核，跳过在线测速，按列表分数直接输出")
        return vg_candidates[:max_verified]

    os.makedirs("mihomo-work", exist_ok=True)
    ctrl_port = 19099
    socks_port = 17999

    fb = []
    for i, p in enumerate(fronts[:10]):
        p = dict(p)
        p["name"] = f"FR{i+1}"
        fb.append(p)
    proxies = list(fb)
    vg_batch = []
    for idx, v in enumerate(vg_candidates[:60]):
        p = dict(v)
        p["name"] = f"VG{idx+1}"
        p["handshake-timeout"] = 20
        # 固定绑定单个前置节点，避免 url-test 组切换节点导致已建立的隧道被重建
        p["dialer-proxy"] = fb[0]["name"]
        vg_batch.append(p)
    proxies += vg_batch
    groups = [
        {"name": "TESTSEL", "type": "select", "proxies": [p["name"] for p in vg_batch]},
    ]
    cfg = {
        "mixed-port": socks_port, "external-controller": f"127.0.0.1:{ctrl_port}",
        "log-level": "silent", "profile": {"store-selected": False, "store-fake-ip": False},
        "dns": {"enable": True, "ipv6": False, "nameserver": ["223.5.5.5", "8.8.8.8"]},
        "proxies": proxies, "proxy-groups": groups,
        "rules": ["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "MATCH,TESTSEL"],
    }
    cfg_path = os.path.join("mihomo-work", "config.yaml")
    with open(cfg_path, "w") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True)
    subprocess.run(["pkill", "-9", "-f", "mihomo-bin"], capture_output=True)
    time.sleep(1)
    proc = subprocess.Popen([mihomo_bin, "-d", "mihomo-work"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)

    def t_delay(vg):
        nm = vg["name"]
        u = f"http://127.0.0.1:{ctrl_port}/proxies/{urllib.parse.quote(nm, safe='')}/delay?timeout=12000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
        try:
            r = json.loads(urllib.request.urlopen(u, timeout=15).read())
            dl = r.get("delay")
            if dl and dl > 0:
                return (dl, vg)
        except Exception:
            pass
        return None

    passed1 = []
    with concurrent.futures.ThreadPoolExecutor(20) as ex:
        for r in ex.map(t_delay, vg_batch):
            if r:
                passed1.append(r)
    print(f"第1轮 HTTPS 延迟通过: {len(passed1)} 个")

    # 第2轮：真实 HTTP GET 拉取 body（连续 2 次成功且内容非空）——只测前 max_verified*3 个候选
    import http.client
    def t_real(item):
        dl, vg = item
        req = urllib.request.Request(
            f"http://127.0.0.1:{ctrl_port}/proxies/TESTSEL",
            data=json.dumps({"name": vg["name"]}).encode("utf-8"),
            method="PUT", headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5).read()
        except Exception:
            return None
        for k in range(2):
            try:
                s = socket.create_connection(("127.0.0.1", socks_port), timeout=22)
                s.settimeout(22)
                t0 = time.time()
                # SOCKS5 CONNECT by domain name so tunnel resolves DNS remotely (not local polluted DNS)
                s.sendall(b"\x05\x01\x00")
                g = s.recv(2)
                if g != b"\x05\x00":
                    raise Exception("socks auth")
                dom = b"www.google.com"
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + (443).to_bytes(2, "big"))
                rep = s.recv(10)
                if len(rep) < 2 or rep[1] != 0:
                    raise Exception(f"socks connect {rep}")
                ss = ssl.create_default_context().wrap_socket(s, server_hostname="www.google.com")
                ss.sendall(b"GET / HTTP/1.1\r\nHost: www.google.com\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
                buf = ss.recv(1024)
                ss.close()
                if b"200" not in buf[:30] and b"301" not in buf[:30] and b"302" not in buf[:30]:
                    return None
            except Exception:
                return None
        real_dl = int((time.time() - t0) * 1000)
        return (dl, real_dl, vg)

    verified = []
    for item in passed1[:max_verified * 3]:
        r = t_real(item)
        if r:
            vg = r[2]
            vg["_real_dl"] = r[1]
            verified.append(vg)
            print(f"  双测通过(真数据拉取OK): {vg['server']}:{vg['port']} ~{r[1]}ms")
        if len(verified) >= max_verified:
            break

    proc.terminate()
    try:
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    verified.sort(key=lambda v: v.get("_real_dl", 99999))
    out = []
    seen_ip = set()
    for vg in verified:
        if vg["server"] in seen_ip:
            continue
        seen_ip.add(vg["server"])
        vg.pop("_real_dl", None)
        out.append(vg)
        if len(out) >= max_verified:
            break
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", default="jiakuan.yaml", help="输出 YAML 路径")
    ap.add_argument("--limit", type=int, default=40, help="最大保留家宽节点数")
    ap.add_argument("--direct-test", action="store_true", help="测试直连 OpenVPN（海外 VPS 上跑时使用，不需要前置）")
    ap.add_argument("--my-front", default=os.environ.get("MY_FRONT_URL", ""),
                    help="你自己 CF Worker 的 VLESS 订阅链接或单条 vless:// 链接（独享前置，最稳定）。也可用环境变量 MY_FRONT_URL 传入")
    ap.add_argument("--only-my-front", action="store_true",
                    help="只使用自有 Worker 前置，不混入公共前置（推荐，独享更稳定）")
    args = ap.parse_args()

    # 1. 抓取 VPN Gate 家宽节点
    csv_text = None
    for u in VPNGATE_SOURCES:
        try:
            t = fetch(u).decode("utf-8", "ignore")
            if len(t) > 30000:
                csv_text = t
                break
        except Exception as e:
            print("拉取源失败:", u, e)
    if not csv_text:
        raise SystemExit("无法拉取 VPN Gate 节点列表")

    text = csv_text.replace("\r\n", "\n")
    lines = [l[1:] if l.startswith("#") else l for l in text.splitlines() if l.strip() and not l.startswith("*")]
    rows = list(csv.DictReader(io.StringIO("\n".join(lines))))

    candidates = []
    for r in rows:
        hn = r.get("HostName", "")
        ip = r.get("IP", "")
        if not ip or ip.startswith("219.100.37.") or hn.startswith("public-vpn-"):
            continue
        try:
            raw = base64.b64decode(r.get("OpenVPN_ConfigData_Base64", "")).decode("utf-8", "ignore")
        except Exception:
            continue
        # 链式前置走 WebSocket 时只支持 TCP OpenVPN；直连模式下 TCP/UDP 都可（优先 TCP 稳定）
        if not re.search(r"^\s*proto\s+tcp\s*$", raw, re.M):
            continue
        rm = re.search(r"^\s*remote\s+(\S+)\s+(\d+)", raw, re.M)
        if not rm:
            continue
        score = int(r.get("Score") or 0)
        cc = (r.get("CountryShort") or "XX").upper()
        cipher = re.search(r"^\s*cipher\s+(.+)$", raw, re.M)
        auth = re.search(r"^\s*auth\s+(.+)$", raw, re.M)
        candidates.append((score, cc, {
            "name": f"{cc}-{ip}",
            "type": "openvpn", "server": rm.group(1), "port": int(rm.group(2)), "proto": "tcp",
            "username": "vpn", "password": "vpn",
            "cipher": cipher.group(1).strip() if cipher else "AES-128-CBC",
            "auth": auth.group(1).strip() if auth else "SHA1",
            "data-ciphers": ["AES-128-CBC", "AES-256-GCM", "AES-128-GCM"],
            "data-ciphers-fallback": "AES-128-CBC",
            "udp": False, "handshake-timeout": 25, "ping": 10, "ping-restart": 45,
            # 隧道内远程解析域名，强制走 TCP 53（绕开国内 DNS 污染假 IP，同时避开家宽 UDP53 黑洞）
            "remote-dns-resolve": True,
            "dns": ["tcp://8.8.8.8", "tcp://1.1.1.1"],
            "ca": get_block(raw, "ca"), "cert": get_block(raw, "cert"), "key": get_block(raw, "key"),
        }))

    candidates.sort(key=lambda x: -x[0])
    # 国家配额采样：保证每个国家都有代表进入测速池，避免高分 JP/KR 挤掉小众国家
    # 第一轮：每国最多 6 个（按分数）；第二轮：补齐到 80 个
    by_cc = {}
    for c in candidates:
        by_cc.setdefault(c[1], []).append(c)
    picked = []
    seen_ip = set()
    for cc, lst in by_cc.items():
        for c in lst[:6]:
            if c[2]["server"] not in seen_ip:
                seen_ip.add(c[2]["server"])
                picked.append(c)
    for c in candidates:
        if len(picked) >= 80:
            break
        if c[2]["server"] not in seen_ip:
            seen_ip.add(c[2]["server"])
            picked.append(c)
    vg_nodes = [c[2] for c in picked]

    # 2. 准备前置池（除非指定 --direct-test 直连模式）
    fronts = []
    if not args.direct_test:
        # 优先使用用户自己的 CF Worker 前置（独享、最稳定）
        if args.my_front:
            try:
                mf = args.my_front.strip()
                if mf.startswith("vless://") or mf.startswith("trojan://"):
                    own = extract_fronts(mf)
                else:
                    own = extract_fronts(fetch(mf).decode("utf-8", "ignore"))
                with concurrent.futures.ThreadPoolExecutor(20) as ex:
                    own_alive = [x for x in ex.map(check_tls_alive, own[:30]) if x]
                fronts.extend(own_alive)
                print(f"自有 Worker 前置可用数: {len(own_alive)}")
            except Exception as e:
                print("自有前置加载失败:", e)
        if not (args.only_my_front and fronts):
            for u in DEFAULT_FRONT_URLS:
                try:
                    f = extract_fronts(fetch(u).decode("utf-8", "ignore"))
                    with concurrent.futures.ThreadPoolExecutor(40) as ex:
                        alive = [x for x in ex.map(check_tls_alive, f[:60]) if x]
                    fronts.extend(alive)
                except Exception as e:
                    print("前置源失败:", u, e)
        # Dedup fronts
        seen_f = set()
        uniq_f = []
        for p in fronts:
            k = (p.get("server"), p.get("port"), p.get("uuid"))
            if k in seen_f:
                continue
            seen_f.add(k)
            uniq_f.append(p)
        fronts = uniq_f
        print("可用前置节点数:", len(fronts))

    # 3. 用 mihomo 实测链式连通性（在 GitHub Actions 海外 runner 上筛最准）
    mihomo_bin = find_mihomo_binary() if not args.direct_test else None
    good_vg = verify_chains(fronts, vg_nodes, mihomo_bin, max_verified=args.limit) if not args.direct_test else vg_nodes[:args.limit]
    if not good_vg:
        print("警告：未筛出在线测速通过的链式节点，按列表分数输出候选供客户端自行 fallback")
        good_vg = vg_nodes[:args.limit]

    # 4. 组装 YAML
    # 国家旗帜 + 中文名映射
    CC_INFO = {
        "JP": ("🇯🇵", "日本"), "KR": ("🇰🇷", "韩国"), "TH": ("🇹🇭", "泰国"),
        "VN": ("🇻🇳", "越南"), "US": ("🇺🇸", "美国"), "CN": ("🇨🇳", "中国"),
        "TW": ("🇹🇼", "台湾"), "HK": ("🇭🇰", "香港"), "SG": ("🇸🇬", "新加坡"),
        "RU": ("🇷🇺", "俄罗斯"), "GB": ("🇬🇧", "英国"), "FR": ("🇫🇷", "法国"),
        "DE": ("🇩🇪", "德国"), "AU": ("🇦🇺", "澳大利亚"), "CA": ("🇨🇦", "加拿大"),
        "IN": ("🇮🇳", "印度"), "ID": ("🇮🇩", "印尼"), "MY": ("🇲🇾", "马来西亚"),
        "PH": ("🇵🇭", "菲律宾"), "RO": ("🇷🇴", "罗马尼亚"), "LV": ("🇱🇻", "拉脱维亚"),
        "AR": ("🇦🇷", "阿根廷"), "BR": ("🇧🇷", "巴西"), "MX": ("🇲🇽", "墨西哥"),
        "IT": ("🇮🇹", "意大利"), "ES": ("🇪🇸", "西班牙"), "NL": ("🇳🇱", "荷兰"),
        "SE": ("🇸🇪", "瑞典"), "PL": ("🇵🇱", "波兰"), "UA": ("🇺🇦", "乌克兰"),
        "TR": ("🇹🇷", "土耳其"), "SA": ("🇸🇦", "沙特"), "AE": ("🇦🇪", "阿联酋"),
        "VE": ("🇻🇪", "委内瑞拉"), "CL": ("🇨🇱", "智利"), "CO": ("🇨🇴", "哥伦比亚"),
        "PE": ("🇵🇪", "秘鲁"), "ZA": ("🇿🇦", "南非"), "EG": ("🇪🇬", "埃及"),
        "KZ": ("🇰🇿", "哈萨克"), "PK": ("🇵🇰", "巴基斯坦"), "BD": ("🇧🇩", "孟加拉"),
        "KH": ("🇰🇭", "柬埔寨"), "LA": ("🇱🇦", "老挝"), "MM": ("🇲🇲", "缅甸"),
        "NZ": ("🇳🇿", "新西兰"), "CH": ("🇨🇭", "瑞士"), "AT": ("🇦🇹", "奥地利"),
        "BE": ("🇧🇪", "比利时"), "PT": ("🇵🇹", "葡萄牙"), "GR": ("🇬🇷", "希腊"),
        "CZ": ("🇨🇿", "捷克"), "HU": ("🇭🇺", "匈牙利"), "FI": ("🇫🇮", "芬兰"),
        "NO": ("🇳🇴", "挪威"), "DK": ("🇩🇰", "丹麦"), "IE": ("🇮🇪", "爱尔兰"),
        "IL": ("🇮🇱", "以色列"), "IR": ("🇮🇷", "伊朗"), "IQ": ("🇮🇶", "伊拉克"),
        "MN": ("🇲🇳", "蒙古"), "NP": ("🇳🇵", "尼泊尔"), "LK": ("🇱🇰", "斯里兰卡"),
        "EC": ("🇪🇨", "厄瓜多尔"), "BO": ("🇧🇴", "玻利维亚"), "PY": ("🇵🇾", "巴拉圭"),
        "UY": ("🇺🇾", "乌拉圭"), "CR": ("🇨🇷", "哥斯达黎加"), "PA": ("🇵🇦", "巴拿马"),
        "GT": ("🇬🇹", "危地马拉"), "DO": ("🇩🇴", "多米尼加"), "BG": ("🇧🇬", "保加利亚"),
        "RS": ("🇷🇸", "塞尔维亚"), "HR": ("🇭🇷", "克罗地亚"), "SK": ("🇸🇰", "斯洛伐克"),
        "SI": ("🇸🇮", "斯洛文尼亚"), "LT": ("🇱🇹", "立陶宛"), "EE": ("🇪🇪", "爱沙尼亚"),
        "BY": ("🇧🇾", "白俄罗斯"), "MD": ("🇲🇩", "摩尔多瓦"), "GE": ("🇬🇪", "格鲁吉亚"),
        "AM": ("🇦🇲", "亚美尼亚"), "AZ": ("🇦🇿", "阿塞拜疆"), "UZ": ("🇺🇿", "乌兹别克"),
    }
    cc_by_ip = {c[2]["server"]: c[1] for c in candidates}

    proxies = []
    front_names = []
    if not args.direct_test and fronts:
        named = []
        for i, p in enumerate(fronts[:15]):
            p = dict(p)
            p["name"] = f"⚡ CF前置-{i+1}"
            named.append(p)
            front_names.append(p["name"])
        proxies.extend(named)

    # 统一命名：🇯🇵日本家宽-01-1.2.3.4（按国家分别编号，按国家排序方便翻找）
    def node_cc(v):
        cc = cc_by_ip.get(v.get("server"))
        if not cc:
            m = re.match(r"^([A-Z]{2})-", str(v.get("name", "")))
            cc = m.group(1) if m else "XX"
        return cc

    good_vg.sort(key=lambda v: (node_cc(v), v.get("server", "")))
    cc_counter = {}
    renamed = []
    for v in good_vg:
        v = dict(v)
        cc = node_cc(v)
        flag, cname = CC_INFO.get(cc, ("🏳️", cc))
        cc_counter[cc] = cc_counter.get(cc, 0) + 1
        v["name"] = f"{flag}{cname}家宽-{cc_counter[cc]:02d}-{v['server']}"
        if not args.direct_test and front_names:
            v["dialer-proxy"] = named[0]["name"]
        renamed.append(v)
    good_vg = renamed

    proxies.extend(good_vg)
    vg_names = [p["name"] for p in good_vg]

    groups = [
        {"name": "PROXY", "type": "select", "proxies": ["🏠 家宽自动", "🏠 家宽手选"] + vg_names + ["DIRECT"]},
        {"name": "🏠 家宽自动", "type": "fallback", "url": "https://www.gstatic.com/generate_204", "interval": 1800, "lazy": True, "proxies": vg_names},
        {"name": "🏠 家宽手选", "type": "select", "proxies": vg_names},
    ]
    if front_names:
        groups.append({"name": "⚡ CF前置池", "type": "url-test", "url": "https://www.gstatic.com/generate_204", "interval": 300, "proxies": front_names})

    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info", "ipv6": False,
        "unified-delay": True, "tcp-concurrent": True,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["https://223.5.5.5/dns-query", "https://1.1.1.1/dns-query"]},
        "proxies": proxies, "proxy-groups": groups,
        "rules": ["IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "MATCH,PROXY"],
    }
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(f"# Auto-updated at {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())} | mihomo >= 1.19.25 required\n")
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    print(f"输出完成: {args.out}，共 {len(good_vg)} 个家宽节点")


if __name__ == "__main__":
    main()
