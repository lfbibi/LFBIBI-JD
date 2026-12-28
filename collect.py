#!/usr/bin/env python3
"""LFBIBI-JD: 把 cf-linglu 三份优选源转换成 edgetunnel 自定义优选可用的清单。

流程（每小时由 GitHub Actions 运行）：
1. 抓多份公开优选源，解析去重，deny.txt 里的拉黑地址直接剔除。
   源排查：每轮记每个源的内容指纹，48 小时没变化判定停更、自动停用，
   并从 candidates.txt 备用源池激活新源顶上。
2. 第一层验证：逐个 TCP+TLS 握手，SNI 用订阅域名 10000.lfbibibi.cv，
   证书校验通过才算「真能接这个节点后台的 CF 边缘」，死的/非 CF 的刷掉。
3. 第二层测速：TLS 通过者不限数量，全部轮换用 Globalping 探针
   （移动 + 电信）请求 /cdn-cgi/trace 测探针 TCP 延迟，并从
   返回的 colo 读出实际落到的 Cloudflare 机房国家/城市（优选是
   anycast，查 IP 归属地全是美国没意义，colo 才是真落地）。
   探针免费额度 250 tests/小时，一轮测 110 条（220 tests），
   结果存进 status.json 滚动积累，全部轮一遍约 17 小时。
   排序看移动、电信两探针里慢的那个，两家都快才靠前。
4. 探针延迟 500ms 以下入围，发布最快 100 条到 nodes.txt，
   第 101~200 名发布到 nodes-backup.txt 作备用清单，
   格式 地址:443#TG灵风-优选NN·国家，
   把两份清单的 raw 地址填进 edgetunnel 后台「自定义优选」即可。

兜底：探针整层失败（限流等）时按第一层延迟发布并在 status.json 标注；
第一层通过数太少时保留旧清单不覆盖。
"""
import concurrent.futures
import os
import statistics
import hashlib
import json
import re
import socket
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SNI = "10000.lfbibibi.cv"
SOURCES = [
    ("qilin_ip", "https://raw.githubusercontent.com/yanghanhanyingshi/cf-linglu/refs/heads/main/qilin_ip.txt"),
    ("linglu-03", "https://raw.githubusercontent.com/yanghanhanyingshi/cf-linglu/refs/heads/main/linglu-03.txt"),
    ("vps789", "https://raw.githubusercontent.com/yanghanhanyingshi/cf-linglu/refs/heads/main/vps789.txt"),
    ("bestcf-domain", "https://bestcf.tools12345.com/domain/all.txt"),
    ("joname1", "https://raw.githubusercontent.com/joname1/BestCFip/refs/heads/main/ipv4.txt"),
    ("wetest", "https://bestcf.tools12345.com/wetest/ipv4.txt"),
    ("ymyuuu", "https://raw.githubusercontent.com/ymyuuu/IPDB/refs/heads/main/BestCF/bestcfv4.txt"),
    ("lancelot", "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top400.txt"),
    ("bestcf-domain-top", "https://bestcf.tools12345.com/domain/Domain-TOP.txt"),
    ("bestcf-domain-asia", "https://bestcf.tools12345.com/domain/Domain-Asia.txt"),
    ("bestcf-tiancheng", "https://bestcf.tools12345.com/tiancheng/all.txt"),
    ("bestcf-wuya", "https://bestcf.tools12345.com/domain/wuya/all.txt"),
    ("bestcf-uouin", "https://bestcf.tools12345.com/uouin/all.txt"),
    ("bestcf-luoli", "https://bestcf.tools12345.com/luoli/all.txt"),
    ("bestcf-ircf", "https://bestcf.tools12345.com/domain/ircf/all.txt"),
    ("junzhen-telecom", "https://cf.junzhen.qzz.io/best_ips_bj.txt"),
    ("junzhen-unicom", "https://cf.junzhen.qzz.io/best_ips.txt"),
    ("svip-s", "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/best_ips.txt"),
    ("bestcf-mia", "https://bestcf.tools12345.com/xinyitang3/ipv4.txt"),
    ("love-ztm", "https://raw.githubusercontent.com/love-ztm/cfip/refs/heads/main/ubest_ips.txt"),
]
PUBLISH_N = 100      # 发布最快 100 条
PROBE_MAX_MS = 500      # 探针延迟 500ms 以下才入围发布
PROBE_BATCH = 110
FRESH_BATCH = 15     # 每轮抽测已发布节点保鲜（占 110 额度内的 15 条）
COUNTRY_CAP = 30     # 主清单单国上限，防单机房抖动大面积受影响
AUTO_DENY_FAILS = 3  # 探针连续测不通次数达到后自动拉黑
AUTO_DENY_DAYS = 30  # 自动拉黑天数       # 每轮探针测速条数（110*2 探针=220 tests，额度 250/小时内；
                     # 全部 TLS 通过者不限数量轮换测，结果存 status.json 滚动积累）
PROBE_STATE_TTL = 36 * 3600  # 探针测速结果有效期（秒），过期不参与发布
PROBE_LOCATIONS = [{"country": "CN", "asn": 56040}, {"country": "CN", "asn": 4134}]  # 移动 + 电信
# Cloudflare colo 代码 -> 国家/城市（只列常见，查不到就原样显示代码）
COLO_NAME = {
    "HKG": "香港", "SIN": "新加坡", "NRT": "日本东京", "KIX": "日本大阪",
    "TPE": "台湾台北", "ICN": "韩国首尔", "BKK": "泰国曼谷",
    "KUL": "马来西亚吉隆坡", "CGK": "印尼雅加达", "MNL": "菲律宾马尼拉",
    "HAN": "越南河内", "SGN": "越南胡志明", "BOM": "印度孟买",
    "DEL": "印度德里", "MAA": "印度金奈", "BLR": "印度班加罗尔",
    "SYD": "澳大利亚悉尼", "MEL": "澳大利亚墨尔本", "PER": "澳大利亚珀斯",
    "LAX": "美国洛杉矶", "SJC": "美国圣何塞", "SEA": "美国西雅图",
    "ORD": "美国芝加哥", "DFW": "美国达拉斯", "IAD": "美国华盛顿",
    "EWR": "美国纽瓦克", "ATL": "美国亚特兰大", "MIA": "美国迈阿密",
    "DEN": "美国丹佛", "PHX": "美国凤凰城", "PDX": "美国波特兰",
    "YYZ": "加拿大多伦多", "YVR": "加拿大温哥华",
    "LHR": "英国伦敦", "FRA": "德国法兰克福", "CDG": "法国巴黎",
    "AMS": "荷兰阿姆斯特丹", "MAD": "西班牙马德里", "MXP": "意大利米兰",
    "ARN": "瑞典斯德哥尔摩", "WAW": "波兰华沙", "VIE": "奥地利维也纳",
    "ZRH": "瑞士苏黎世", "BRU": "比利时布鲁塞尔", "DUB": "爱尔兰都柏林",
    "CPH": "丹麦哥本哈根", "HEL": "芬兰赫尔辛基", "PRG": "捷克布拉格",
    "DXB": "阿联酋迪拜", "DOH": "卡塔尔多哈", "TLV": "以色列特拉维夫",
    "GRU": "巴西圣保罗", "SCL": "智利圣地亚哥", "JNB": "南非约翰内斯堡",
}
UA = {"User-Agent": "Mozilla/5.0 (lfbibi-jd collector)"}
ROOT = Path(__file__).parent
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def fetch(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "ignore")


SOURCE_STALE_SEC = 48 * 3600  # 源内容 48 小时没变化判定停更，自动停用


def parse_text(text):
    hosts = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        addr = line.split("#")[0].strip().split()[0] if line.split("#")[0].strip() else ""
        host, _, port = addr.rpartition(":")
        if not host:  # 裸地址无端口，按 443 处理
            host = addr
        if "." not in host:
            continue
        hosts.append(host.lower())
    return hosts


def load_candidates():
    """备用源池 candidates.txt：一行「名字 地址」，源停更时自动顶上。"""
    f = ROOT / "candidates.txt"
    out = []
    if f.exists():
        for line in f.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) == 2:
                out.append((parts[0], parts[1]))
    return out


def collect_sources(prev_status, now):
    """抓全部源并做停更排查。返回 (候选dict, 各源条数, 状态dict)。
    每轮记每个源的内容指纹；48 小时没变化的源自动停用，
    并从备用源池激活一个新源顶上（激活记录存 status.json）。"""
    state = dict(prev_status.get("sources_state") or {})
    active_spares = list(prev_status.get("active_spares") or [])
    replaced_dead = list(prev_status.get("replaced_dead") or [])
    legacy_status = "replaced_dead" not in prev_status and bool(active_spares)
    spares = load_candidates()
    spare_map = dict(spares)
    all_sources = SOURCES + [(n, spare_map[n]) for n in active_spares if n in spare_map]

    per_source = {}
    counts = {}
    for name, url in all_sources:
        try:
            text = fetch(url)
        except Exception as e:
            print(f"source {name} fetch failed: {e}")
            counts[name] = 0
            per_source[name] = []
            continue
        hosts = parse_text(text)
        per_source[name] = hosts
        counts[name] = len(hosts)
        fp = hashlib.md5(text.encode()).hexdigest()
        old = state.get(name) or {}
        if old.get("hash") != fp:
            state[name] = {"hash": fp, "last_changed": now}
        print(f"source {name}: {len(hosts)} lines")

    stale = [n for n, _ in all_sources
             if now - (state.get(n) or {}).get("last_changed", now) > SOURCE_STALE_SEC]
    # 已顶替过的停更源不再重复激活备用源；源恢复更新后移出名单，
    # 日后再次停更可再顶替一次。
    if legacy_status:
        # 旧版 status.json 没记已顶替名单，但已有激活的备用源：
        # 现有停更源视为已顶替，避免升级后把备用池再吃一遍。
        replaced_dead = list(stale)
    replaced_dead = [n for n in replaced_dead if n in stale]
    replaced = []
    if stale:
        print(f"stale sources (>48h unchanged): {stale}")
        for dead in [n for n in stale if n not in replaced_dead]:
            nxt = next((n for n, _ in spares
                        if n not in active_spares and n not in stale), None)
            if not nxt:
                print("spare pool empty, no replacement")
                break
            active_spares.append(nxt)
            replaced_dead.append(dead)
            replaced.append({"dead": dead, "spare": nxt})
            try:
                text = fetch(spare_map[nxt])
                per_source[nxt] = parse_text(text)
                counts[nxt] = len(per_source[nxt])
                state[nxt] = {"hash": hashlib.md5(text.encode()).hexdigest(),
                              "last_changed": now}
                print(f"spare activated: {nxt} ({counts[nxt]} lines) replaces {dead}")
            except Exception as e:
                print(f"spare {nxt} fetch failed: {e}")
                per_source[nxt] = []
                counts[nxt] = 0

    out = {}
    for name, _ in all_sources + [(r["spare"], "") for r in replaced]:
        if name in stale:
            continue
        for host in per_source.get(name, []):
            if host not in out:
                out[host] = {"source": name, "is_ip": bool(IP_RE.match(host))}
    info = {"sources_state": state, "active_spares": active_spares,
            "replaced_dead": replaced_dead,
            "stale_sources": stale, "replaced_sources": replaced,
            "spare_pool_left": len([n for n, _ in spares if n not in active_spares])}
    return out, counts, info


CTX = ssl.create_default_context()


def tls_check(host):
    """TCP+TLS 握手（SNI=订阅域名，校验证书）。返回毫秒或 None。"""
    t0 = time.time()
    try:
        ip = host if IP_RE.match(host) else socket.gethostbyname(host)
        raw = socket.create_connection((ip, 443), timeout=5)
        with CTX.wrap_socket(raw, server_hostname=SNI) as ss:
            ss.getpeercert()
        return (time.time() - t0) * 1000
    except Exception:
        return None


def globalping_probe(host):
    """移动 + 电信 2 探针请求 /cdn-cgi/trace，返回 [(tcp毫秒, colo代码), ...]；
    API 异常返回 None。colo 是实际落到的 CF 机房。"""
    body = json.dumps({
        "type": "http", "target": host,
        "locations": PROBE_LOCATIONS, "limit": 2,
        "measurementOptions": {
            "protocol": "HTTPS", "port": 443,
            "request": {"method": "GET", "path": "/cdn-cgi/trace", "host": SNI}},
    }).encode()
    try:
        mid = None
        for attempt in range(3):
            req = urllib.request.Request(
                "https://api.globalping.io/v1/measurements", data=body,
                headers={"Content-Type": "application/json", **UA})
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    mid = json.loads(resp.read().decode()).get("id")
                if isinstance(mid, str):
                    break
            except Exception as e:
                print("globalping post error", host, e)
            time.sleep(5 + attempt * 5)
        if not isinstance(mid, str):
            return None
        for _ in range(10):
            time.sleep(3)
            req = urllib.request.Request(
                "https://api.globalping.io/v1/measurements/" + mid, headers=UA)
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode())
            if data.get("status") == "finished":
                out = []
                for r in data.get("results", []):
                    res = r.get("result") or {}
                    tcp = (res.get("timings") or {}).get("tcp")
                    if tcp is None:
                        continue
                    m = re.search(r"^colo=([A-Z]{3})", res.get("rawBody") or "", re.M)
                    if not m:  # 备用：cf-ray 头尾缀也是 colo 代码
                        ray = (res.get("headers") or {}).get("cf-ray") or ""
                        m = re.search(r"-([A-Z]{3})$", ray)
                    out.append((tcp, m.group(1) if m else None))
                return out
        print("globalping timeout", host)
        return None
    except Exception as e:
        print("globalping error", host, e)
        return None


def load_deny():
    f = ROOT / "deny.txt"
    if not f.exists():
        return set()
    out = set()
    for line in f.read_text().splitlines():
        line = line.strip().split("#")[0].strip().lower()
        if line:
            out.add(line.rpartition(":")[0] if ":" in line else line)
    return out


def tg_alert(status):
    """异常事件发 TG 私聊（需仓库 Secrets 配 TG_BOT_TOKEN / TG_CHAT_ID，未配则跳过）。"""
    token = os.environ.get("TG_BOT_TOKEN")
    chat = os.environ.get("TG_CHAT_ID")
    events = []
    if os.environ.get("TG_TEST") == "true":
        events.append("测试提醒：TG 通道已接通")
    for r in status.get("replaced_sources") or []:
        events.append(f"源停更已换：{r['dead']} → {r['spare']}")
    if status.get("stale_sources") and not status.get("replaced_sources"):
        events.append(f"源停更无备用顶上：{status['stale_sources']}")
    if status.get("newly_auto_denied"):
        events.append(f"自动拉黑 {len(status['newly_auto_denied'])} 个死地址")
    if status.get("mode") == "tls-fallback":
        events.append("探针层异常，本轮按 TLS 延迟兜底发布")
    if status.get("published", 0) < PUBLISH_N:
        events.append(f"发布条数不足：{status.get('published')}")
    if not events:
        return
    print("alert events:", events)
    if not token or not chat:
        print("TG secrets not configured, alert skipped")
        return
    text = "优选清单 LFBIBI-JD 提醒\n" + "\n".join(events)
    try:
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=json.dumps({"chat_id": chat, "text": text}).encode(),
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=15)
        print("TG alert sent")
    except Exception as e:
        print("TG alert failed:", e)


def main():
    now0 = int(time.time())
    prev_status = {}
    if (ROOT / "status.json").exists():
        try:
            prev_status = json.loads((ROOT / "status.json").read_text())
        except Exception:
            prev_status = {}
    cands, counts, src_info = collect_sources(prev_status, now0)
    deny = load_deny()
    auto_deny = {h: until for h, until in (prev_status.get("auto_deny") or {}).items()
                 if until > now0}
    deny |= set(auto_deny)
    denied = [h for h in cands if h in deny]
    for h in denied:
        del cands[h]
    if denied:
        print(f"denied removed: {denied}")
    print(f"unique candidates: {len(cands)}")

    # 第一层：TLS 握手验证
    with concurrent.futures.ThreadPoolExecutor(max_workers=120) as ex:
        results = dict(zip(cands, ex.map(tls_check, cands)))
    passed = {h: ms for h, ms in results.items() if ms is not None}
    print(f"tls passed: {len(passed)}/{len(cands)}")

    status = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": counts,
        "unique": len(cands),
        "tls_passed": len(passed),
        "denied": len(denied),
        "auto_deny": auto_deny,
        **src_info,
    }
    old = ROOT / "nodes.txt"
    old_n = len([l for l in old.read_text().splitlines() if l.strip()]) if old.exists() else 0
    if len(passed) < 15:
        try:  # 保留探针测速积累，别一轮异常清零
            status["probe_state"] = json.loads(
                (ROOT / "status.json").read_text()).get("probe_state") or {}
        except Exception:
            pass
        status.update(ok=False, published=old_n, note="tls passed too few, kept old list")
        (ROOT / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2))
        print("too few passed, keep old list")
        return

    # 第二层：探针测速。TLS 通过者不限数量全部轮换测：
    # 每轮测最久没测的 PROBE_BATCH 条，结果存 status.json 的 probe_state 滚动积累。
    now = int(time.time())
    state = {}
    prev = ROOT / "status.json"
    if prev.exists():
        try:
            state = json.loads(prev.read_text()).get("probe_state") or {}
        except Exception:
            state = {}
    # 只保留仍在候选里且未过期的旧结果
    state = {h: v for h, v in state.items()
             if h in passed and now - v.get("ts", 0) < PROBE_STATE_TTL}
    # 保鲜复测：已发布节点里最久没测的 FRESH_BATCH 条优先复测，掉队立刻换下
    published_hosts = []
    if old.exists():
        for line in old.read_text().splitlines():
            a = line.strip().split("#")[0]
            if ":" in a:
                published_hosts.append(a.rpartition(":")[0].lower())
    fresh = sorted((h for h in published_hosts if h in passed),
                   key=lambda h: state.get(h, {}).get("ts", 0))[:FRESH_BATCH]
    rotation = sorted((h for h in passed if h not in fresh),
                      key=lambda h: (state.get(h, {}).get("ts", 0),
                                     hashlib.md5(h.encode()).hexdigest()))
    pool = fresh + rotation[:PROBE_BATCH - len(fresh)]
    status["fresh_retested"] = len(fresh)
    print(f"probe batch: {len(pool)} of {len(passed)} tls-passed, state {len(state)}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        probe = dict(zip(pool, ex.map(globalping_probe, pool)))
    probe_ok = 0
    fails = dict(prev_status.get("probe_fails") or {})
    newly_auto_denied = []
    for h, res in probe.items():
        if res:
            probe_ok += 1
            ms = round(max(t for t, _ in res))  # 看慢的那家
            hist = ((state.get(h) or {}).get("hist") or [])[-4:] + [ms]
            state[h] = {"ms": ms, "hist": hist,
                        "colo": min(res)[1], "probes": len(res), "ts": now}
            fails.pop(h, None)
        elif res is not None:
            state.pop(h, None)  # 探针明确测不通，旧结果作废
            fails[h] = fails.get(h, 0) + 1
            if fails[h] >= AUTO_DENY_FAILS:
                auto_deny[h] = now + AUTO_DENY_DAYS * 86400
                newly_auto_denied.append(h)
                fails.pop(h, None)
    status["probe_fails"] = fails
    status["auto_deny"] = auto_deny
    status["newly_auto_denied"] = newly_auto_denied
    if newly_auto_denied:
        print(f"auto-denied after {AUTO_DENY_FAILS} fails: {newly_auto_denied}")
    status["probe_tested"] = len(pool)
    status["probe_passed"] = probe_ok
    status["probe_state_size"] = len(state)
    status["probe_state"] = state
    print(f"probe passed: {probe_ok}/{len(pool)}, state now {len(state)}")

    # 发布：稳定性评分 = 历史延迟中位数 + 抖动惩罚；香港落地加权优先。
    # 评分 <500 入围，主清单单国最多 COUNTRY_CAP 条。
    def score(h):
        v = state[h]
        hist = v.get("hist") or [v["ms"]]
        jitter = statistics.pstdev(hist) if len(hist) > 1 else 0
        sc = statistics.median(hist) + 0.5 * jitter
        if v.get("colo") == "HKG":
            sc *= 0.85
        return sc
    qualified = sorted((h for h in state if score(h) < PROBE_MAX_MS), key=score)
    status["probe_qualified"] = len(qualified)
    if len(qualified) >= 15:
        chosen, rest, per_country = [], [], {}
        for h in qualified:
            place = COLO_NAME.get(state[h].get("colo"), state[h].get("colo")) or "未知"
            if len(chosen) < PUBLISH_N and per_country.get(place, 0) < COUNTRY_CAP:
                chosen.append(h)
                per_country[place] = per_country.get(place, 0) + 1
            else:
                rest.append(h)
        if len(chosen) < PUBLISH_N:  # 国家太少凑不满时放宽上限补齐
            fill = rest[:PUBLISH_N - len(chosen)]
            chosen += fill
            rest = [h for h in rest if h not in fill]
        lines = []
        colo_dist = {}
        for i, h in enumerate(chosen):
            colo = state[h].get("colo")
            place = COLO_NAME.get(colo, colo) if colo else None
            if place:
                colo_dist[place] = colo_dist.get(place, 0) + 1
            name = f"TG灵风-优选{i+1:02d}" + (f"·{place}" if place else "")
            lines.append(f"{h}:443#{name}")
        status["mode"] = "probe"
        status["colo"] = colo_dist
        backup = rest[:PUBLISH_N]
        blines = []
        for i, h in enumerate(backup):
            colo = state[h].get("colo")
            place = COLO_NAME.get(colo, colo) if colo else None
            name = f"TG灵风-备用{i+1:02d}" + (f"·{place}" if place else "")
            blines.append(f"{h}:443#{name}")
        (ROOT / "nodes-backup.txt").write_text("\n".join(blines) + ("\n" if blines else ""))
        status["backup_published"] = len(blines)
    else:
        chosen = sorted(passed, key=lambda h: passed[h])[:PUBLISH_N]
        lines = [f"{h}:443#TG灵风-优选{i+1:02d}" for i, h in enumerate(chosen)]
        status["mode"] = "tls-fallback"
        print("probe layer weak, fallback to tls ranking")

    if len(lines) < 15 and old_n >= 15:
        status.update(ok=False, published=old_n, note="published too few, kept old list")
        (ROOT / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2))
        print("too few to publish, keep old list")
        return

    old.write_text("\n".join(lines) + "\n")
    status.update(ok=True, published=len(lines),
                  top=[l.split("#")[1] + " " + l.split(":")[0] for l in lines[:5]])
    (ROOT / "status.json").write_text(json.dumps(status, ensure_ascii=False, indent=2))
    tg_alert(status)
    print(f"published {len(lines)} nodes, mode={status['mode']}")
    for l in lines:
        print(" ", l)


if __name__ == "__main__":
    main()
