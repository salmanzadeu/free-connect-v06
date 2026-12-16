args = parse_args()
if args.clear_output:
    # پاک کردن فایل‌های خروجی قبلی
    ...


import argparse


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="اجرای ارزیابی مرحله‌ای")
    parser.add_argument(
        "--clear-output",
        action="store_true",
        help="پاک کردن فایل‌های خروجی قبلی قبل از شروع اجرا",
    )
    return parser.parse_args()


import asyncio
from staged_evaluator import (
    clear_output_files,
    run_staged_evaluation,
    write_results_csv,
    write_results_json,
)

CSV_OUT = "outputs/scan_results.csv"
JSON_OUT = "outputs/scan_results.json"


async def main() -> None:
    # ۱. پاک کردن نتایج قبلی قبل از شروع اسکن جدید
    clear_output_files([CSV_OUT, JSON_OUT])

    # فرض کنیم latency_fn و speed_fn شما از قبل تعریف شده‌اند
    results = await run_staged_evaluation(
        targets=["104.16.0.1", "104.16.0.2"],
        latency_fn=my_latency_fn,
        speed_fn=my_speed_fn,
        mode="normal",
    )

    # ۲. ثبت نتایج جدید (با حالت 'w' فایل قبلی بازنویسی می‌شود)
    write_results_csv(results, CSV_OUT)
    write_results_json(results, JSON_OUT)
    print("نتایج قبلی پاک شدند و نتایج جدید ذخیره شدند.")


if __name__ == "__main__":
    asyncio.run(main())

from staged_evaluator import (
    AsyncRateLimiter,
    CandidateMetrics,
    ScoreWeights,
    run_staged_evaluation,
)
import base64
import concurrent.futures
import csv
import json
import random
import re
import socket
import time
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).parent
OUT = ROOT / "output"
OUT.mkdir(exist_ok=True)

MAX_OUTPUT = 30
MAX_TEST = 600
TIMEOUT = 3
FETCH_TIMEOUT = 15
TEST_ROUNDS = 2
WORKERS = 30
SHUFFLE_CANDIDATES = True

MAX_AVG_MS = 1200
REQUIRE_ALL_ROUNDS = True

ALLOWED = {
    "vless", "vmess", "trojan", "ss",
    "ssr", "hysteria2", "hy2", "tuic"
}

INVALID_HOSTS = {"", "localhost", "127.0.0.1", "0.0.0.0", "::1"}

CONFIG_PATTERN = re.compile(
    r'(?i)(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic)://[^\s<>"\']+'
)


def decode_base64_smart(text: str) -> str:
    cleaned = re.sub(r"\s+", "", text.strip())
    if not cleaned:
        return ""
    padded = cleaned + "=" * (-len(cleaned) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = decoder(padded)
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            if decoded:
                return decoded
        except Exception:
            continue
    return ""


def encode_base64_lines(lines: list[str]) -> str:
    if not lines:
        return ""
    raw_text = "\n".join(lines) + "\n"
    return base64.b64encode(raw_text.encode("utf-8")).decode("ascii")


def fetch(url: str) -> list[str]:
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "FREE-CONNECT-V6/1.0",
                "Accept": "*/*",
            },
        )
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as r:
            data = r.read(8_000_000).decode("utf-8", errors="ignore")

        if "://" not in data:
            decoded = decode_base64_smart(data)
            if "://" in decoded:
                data = decoded

        return CONFIG_PATTERN.findall(data)
    except Exception as e:
        print(f"Source error ({url}): {e}")
        return []


def endpoint(line: str) -> tuple[str, int] | None:
    try:
        clean_line = line.strip()
        if len(clean_line) < 20 or "://" not in clean_line:
            return None

        scheme = clean_line.split("://", 1)[0].lower()
        if scheme not in ALLOWED:
            return None

        host: str | None = None
        port: int | None = None

        if scheme == "vmess":
            payload = clean_line.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            decoded_json = decode_base64_smart(payload)
            if not decoded_json:
                return None
            obj = json.loads(decoded_json)
            if not isinstance(obj, dict):
                return None
            host = str(obj.get("add", "")).strip().lower()
            port = int(obj.get("port", 0))
        else:
            try:
                p = urlsplit(clean_line)
                host = p.hostname.lower() if p.hostname else None
                port = p.port
            except ValueError:
                host, port = None, None

            if not host or not port:
                body = clean_line.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
                auth_part = body.split("@", 1)[0]
                decoded_part = decode_base64_smart(auth_part)
                if "@" in decoded_part:
                    server_part = decoded_part.rsplit("@", 1)[1]
                    if ":" in server_part:
                        h, p_str = server_part.rsplit(":", 1)
                        host = h.strip("[]").lower()
                        port = int(p_str.split("/", 1)[0])
                elif ":" in decoded_part and not host:
                    h, p_str = decoded_part.rsplit(":", 1)
                    host = h.strip("[]").lower()
                    port = int(p_str.split("/", 1)[0])

        if host and port and 1 <= port <= 65535:
            clean_host = host.strip("[]").lower()
            if clean_host in INVALID_HOSTS:
                return None
            return clean_host, int(port)

    except Exception:
        return None

    return None


def test_once(host: str, port: int) -> int | None:
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return max(1, round((time.monotonic() - start) * 1000))
    except OSError:
        return None


def test_config(line: str) -> dict | None:
    ep = endpoint(line)
    if not ep:
        return None

    host, port = ep
    results = []

    for _ in range(TEST_ROUNDS):
        latency = test_once(host, port)
        if latency is not None:
            results.append(latency)

    if not results:
        return None

    scheme = line.split("://", 1)[0].lower()
    average = round(sum(results) / len(results))
    success = len(results)

    return {
        "line": line,
        "protocol": scheme,
        "host": host,
        "port": port,
        "success": success,
        "average": average,
        "best": min(results),
    }


def load_sources(source_file: Path) -> list[str]:
    if not source_file.exists():
        print(f"Warning: {source_file} not found.")
        return []
    return [
        x.strip()
        for x in source_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if x.strip() and not x.strip().startswith("#")
    ]


def deduplicate_by_endpoint(items: list[dict], limit: int) -> list[dict]:
    seen_endpoints: set[tuple[str, int]] = set()
    unique_items: list[dict] = []
    for item in items:
        key = (item["host"], item["port"])
        if key in seen_endpoints:
            continue
        seen_endpoints.add(key)
        unique_items.append(item)
        if len(unique_items) >= limit:
            break
    return unique_items


def main() -> None:
    started_at = time.monotonic()
    source_file = ROOT / "sources.txt"
    sources = load_sources(source_file)

    candidates: list[str] = []
    if sources:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(WORKERS, len(sources))
        ) as pool:
            for items in pool.map(fetch, sources):
                candidates.extend(items)

    unique_lines = list(dict.fromkeys(x.strip() for x in candidates if "://" in x))

    seen_ep_pre: set[tuple[str, int]] = set()
    pre_deduped: list[str] = []
    for line in unique_lines:
        ep = endpoint(line)
        if not ep:
            continue
        if ep in seen_ep_pre:
            continue
        seen_ep_pre.add(ep)
        pre_deduped.append(line)

    print("Unique lines:", len(unique_lines))
    print("Unique host:port candidates:", len(pre_deduped))

    if SHUFFLE_CANDIDATES:
        random.shuffle(pre_deduped)

    tested = pre_deduped[:MAX_TEST]

    working: list[dict] = []
    if tested:
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
            for result in pool.map(test_config, tested):
                if result:
                    working.append(result)

    working.sort(
        key=lambda x: (
            -x["success"],
            x["average"],
            x["best"],
        )
    )

    filtered_working = [
        x
        for x in working
        if (not REQUIRE_ALL_ROUNDS or x["success"] == TEST_ROUNDS)
        and x["average"] <= MAX_AVG_MS
    ]

    deduped_working = deduplicate_by_endpoint(
        filtered_working, limit=len(filtered_working)
    )
    selected = deduped_working[:MAX_OUTPUT]

    elapsed = round(time.monotonic() - started_at, 2)
    proto_counts = Counter(item["protocol"] for item in selected)

    selected_lines = [x["line"] for x in selected]

    (OUT / "subscription.txt").write_text(
        "\n".join(selected_lines) + ("\n" if selected_lines else ""),
        encoding="utf-8",
    )

    (OUT / "subscription_base64.txt").write_text(
        encode_base64_lines(selected_lines),
        encoding="utf-8",
    )

    with open(OUT / "report.txt", "w", encoding="utf-8") as f:
        f.write("FREE CONNECT V6\n")
        f.write("====================\n")
        f.write(f"Sources loaded: {len(sources)}\n")
        f.write(f"Candidates: {len(candidates)}\n")
        f.write(f"Unique lines: {len(unique_lines)}\n")
        f.write(f"Unique host:port: {len(pre_deduped)}\n")
        f.write(f"Unique tested: {len(tested)}\n")
        f.write(f"TCP reachable: {len(working)}\n")
        f.write(f"Filtered reachable: {len(filtered_working)}\n")
        f.write(f"Deduped reachable: {len(deduped_working)}\n")
        f.write(f"Selected: {len(selected)}\n")
        f.write(f"Test rounds: {TEST_ROUNDS}\n")
        f.write(f"Max avg ms: {MAX_AVG_MS}\n")
        f.write(f"Require all rounds: {REQUIRE_ALL_ROUNDS}\n")
        f.write(f"Elapsed: {elapsed}s\n")
        if proto_counts:
            summary_p = ", ".join(f"{k}: {v}" for k, v in sorted(proto_counts.items()))
            f.write(f"Selected protocols: {summary_p}\n")
        f.write("Note: GitHub runner test, not SIM/Wi-Fi test.\n\n")

        for i, item in enumerate(selected, 1):
            f.write(
                f"{i}. [{item['protocol']}] {item['average']} ms | "
                f"{item['success']}/{TEST_ROUNDS} success | "
                f"{item['host']}:{item['port']} | {item['line']}\n"
            )

    with open(
        OUT / "ranked_candidates.csv",
        "w",
        newline="",
        encoding="utf-8",
    ) as f:
        writer = csv.writer(f)
        writer.writerow([
            "Rank", "Protocol", "Host", "Port",
            "Average ms", "Best ms", "Successful tests", "Configuration"
        ])

        for i, item in enumerate(deduped_working, 1):
            writer.writerow([
                i,
                item["protocol"],
                item["host"],
                item["port"],
                item["average"],
                item["best"],
                item["success"],
                item["line"],
            ])

    print("Selected:", len(selected))
    print("Base64 subscription saved to:", OUT / "subscription_base64.txt")
    print(f"FREE CONNECT V6 completed in {elapsed}s.")


if __name__ == "__main__":
    main()
