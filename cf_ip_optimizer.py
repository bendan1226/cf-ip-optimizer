#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cloudflare IPv4 优选脚本
条件：延迟 <= 300ms，下载速度 >= 5 MB/s
地区：美国 / 香港 / 日本 / 新加坡 / 韩国（按 Cloudflare 机房代码判定）
导出格式：IP:端口#地区   例如 104.16.1.1:443#美国

用法：
    python cf_ip_optimizer.py                # 默认端口 443，扫描 CF 官方 IP 段
    python cf_ip_optimizer.py --port 8443    # 指定端口
    python cf_ip_optimizer.py --count 3000   # 抽样候选 IP 数量（默认 2000）
    python cf_ip_optimizer.py --file ips.txt # 用自己的 IP 列表（一行一个）

依赖：仅 Python 标准库，无需 pip 安装。
"""

import argparse
import ipaddress
import random
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# Cloudflare 官方 IPv4 段（https://www.cloudflare.com/ips-v4）
CF_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

# Cloudflare 机房代码 -> 地区（只保留需要的地区）
COLO_REGION = {
    # 香港
    "HKG": "香港",
    # 日本
    "NRT": "日本", "KIX": "日本", "FUK": "日本", "NGO": "日本",
    # 新加坡
    "SIN": "新加坡",
    # 韩国
    "ICN": "韩国",
    # 美国（主要机房）
    "LAX": "美国", "SFO": "美国", "SJC": "美国", "SEA": "美国",
    "PDX": "美国", "PHX": "美国", "LAS": "美国", "DEN": "美国",
    "DFW": "美国", "IAH": "美国", "AUS": "美国", "SAT": "美国",
    "ORD": "美国", "MSP": "美国", "STL": "美国", "MCI": "美国",
    "ATL": "美国", "MIA": "美国", "MCO": "美国", "TPA": "美国",
    "IAD": "美国", "DCA": "美国", "BWI": "美国", "EWR": "美国",
    "JFK": "美国", "LGA": "美国", "BOS": "美国", "PHL": "美国",
    "PIT": "美国", "DTW": "美国", "CLE": "美国", "CMH": "美国",
    "IND": "美国", "BNA": "美国", "CLT": "美国", "RDU": "美国",
    "SLC": "美国", "ABQ": "美国", "OKC": "美国", "OMA": "美国",
    "ANC": "美国", "HNL": "美国",
}

CF_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443]  # CF 支持的 HTTPS 端口
MAX_LATENCY_MS = 300      # 延迟上限
MIN_SPEED_MBPS = 5.0      # 速度下限 MB/s
SPEED_TEST_BYTES = 10 * 1024 * 1024   # 测速下载量 10MB
SPEED_TEST_TIMEOUT = 8    # 测速超时秒数


def gen_candidates(count):
    """从 CF IP 段随机抽样候选 IP"""
    nets = [ipaddress.ip_network(r) for r in CF_RANGES]
    weights = [n.num_addresses for n in nets]
    ips = set()
    while len(ips) < count:
        net = random.choices(nets, weights=weights)[0]
        ip = net.network_address + random.randint(1, net.num_addresses - 2)
        ips.add(str(ip))
    return list(ips)


def tcp_latency(ip, port, timeout=1.0):
    """TCP 连接延迟（毫秒），失败返回 None"""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return (time.perf_counter() - start) * 1000
    except OSError:
        return None


def https_get(ip, port, host, path, max_bytes, timeout):
    """直连指定 IP 发 HTTPS 请求，返回 (实际下载字节, 耗时秒, 响应头+开头内容)"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    start = time.perf_counter()
    total = 0
    head = b""
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   f"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
            ssock.sendall(req.encode())
            ssock.settimeout(timeout)
            while total < max_bytes:
                try:
                    chunk = ssock.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                if len(head) < 8192:
                    head += chunk[:8192 - len(head)]
                total += len(chunk)
                if time.perf_counter() - start > timeout:
                    break
    return total, time.perf_counter() - start, head


def get_colo(ip, port):
    """通过 /cdn-cgi/trace 获取机房代码"""
    try:
        _, _, head = https_get(ip, port, "speed.cloudflare.com",
                               "/cdn-cgi/trace", 8192, 5)
        for line in head.decode("utf-8", "ignore").splitlines():
            if line.startswith("colo="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return None


def speed_test(ip, port):
    """下载测速，返回 MB/s"""
    try:
        total, elapsed, _ = https_get(
            ip, port, "speed.cloudflare.com",
            f"/__down?bytes={SPEED_TEST_BYTES}",
            SPEED_TEST_BYTES, SPEED_TEST_TIMEOUT)
        if elapsed <= 0 or total < 1024 * 1024:
            return 0.0
        return total / elapsed / (1024 * 1024)
    except OSError:
        return 0.0


def main():
    ap = argparse.ArgumentParser(description="Cloudflare IPv4 优选")
    ap.add_argument("--port", type=int, default=0,
                    help="端口（默认 0=随机， 从 CF 支持的 HTTPS 端口里随机选）")
    ap.add_argument("--count", type=int, default=2000, help="候选 IP 抽样数量")
    ap.add_argument("--file", help="自定义 IP 列表文件（一行一个）")
    ap.add_argument("--out", default="result.txt", help="结果导出文件")
    ap.add_argument("--threads", type=int, default=100, help="并发线程数")
    args = ap.parse_args()

    if args.file:
        with open(args.file, encoding="utf-8") as f:
            candidates = [ln.strip() for ln in f if ln.strip()]
    else:
        candidates = gen_candidates(args.count)
    port_desc = args.port if args.port else f"随机 {CF_HTTPS_PORTS}"
    print(f"候选 IP: {len(candidates)} 个，端口: {port_desc}")
    cand_ports = {ip: (args.port or random.choice(CF_HTTPS_PORTS))
                  for ip in candidates}

    # 第一轮：延迟筛选
    print("第一轮：延迟测试中...")
    passed = []
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futs = {pool.submit(tcp_latency, ip, cand_ports[ip]): ip
                for ip in candidates}
        for fut in as_completed(futs):
            lat = fut.result()
            if lat is not None and lat <= MAX_LATENCY_MS:
                ip = futs[fut]
                passed.append((ip, cand_ports[ip], lat))
    passed.sort(key=lambda x: x[1])
    print(f"延迟 <= {MAX_LATENCY_MS}ms 的有 {len(passed)} 个")

    # 第二轮：地区 + 测速（只测延迟最低的前 200 个，节省时间）
    print("第二轮：地区判定 + 测速中...")
    results = []
    for ip, port, lat in passed[:200]:
        colo = get_colo(ip, port)
        region = COLO_REGION.get(colo or "")
        if not region:
            continue
        speed = speed_test(ip, port)
        print(f"  {ip}:{port} 机房={colo} 地区={region} 延迟={lat:.0f}ms "
              f"速度={speed:.2f}MB/s")
        if speed >= MIN_SPEED_MBPS:
            results.append((ip, port, region, lat, speed))

    # 按地区分组，组内按速度降序
    order = ["美国", "香港", "日本", "新加坡", "韩国"]
    results.sort(key=lambda x: (order.index(x[2]), -x[4]))

    print(f"\n优选完成，共 {len(results)} 个符合条件：")
    lines = []
    for ip, port, region, lat, speed in results:
        line = f"{ip}:{port}#{region}"
        lines.append(line)
        print(f"  {line}  (延迟 {lat:.0f}ms, {speed:.2f}MB/s)")

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))
    print(f"\n结果已导出到 {args.out}")


if __name__ == "__main__":
    sys.exit(main())

# build trigger v2
