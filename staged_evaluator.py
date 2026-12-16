from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class RoundConfig:
    """تنظیمات هر مرحله از تست تدریجی."""
    name: str
    keep_top: int
    sample_bytes: int = 0
    max_attempts: int = 1
    timeout: float = 5.0


@dataclass
class CandidateMetrics:
    """نتایج خام و محاسبه‌شده برای هر گزینه (IP یا کانفیگ)."""
    target: str
    latency_ms: Optional[float] = None
    attempts: int = 0
    successes: int = 0
    bytes_transferred: int = 0
    elapsed_sec: float = 0.0
    best_mbps: float = 0.0
    score: float = 0.0
    meta: Dict[str, object] = field(default_factory=dict)

    @property
    def success_rate(self) -> float:
        if self.attempts <= 0:
            return 0.0
        return self.successes / self.attempts

    def record_speed_sample(self, transferred_bytes: int, duration_sec: float, ok: bool) -> None:
        self.attempts += 1
        if ok and transferred_bytes > 0 and duration_sec > 0:
            self.successes += 1
            self.bytes_transferred += transferred_bytes
            self.elapsed_sec += duration_sec
            mbps = (transferred_bytes * 8.0) / (duration_sec * 1_000_000.0)
            if mbps > self.best_mbps:
                self.best_mbps = mbps


@dataclass(frozen=True)
class ScoreWeights:
    """وزن هر معیار در امتیاز نهایی (جمع وزن‌ها بهتر است ۱.۰ باشد)."""
    speed: float = 0.60
    latency: float = 0.25
    stability: float = 0.15
    max_reference_mbps: float = 100.0
    ideal_latency_ms: float = 60.0
    max_latency_ms: float = 1200.0


class AsyncRateLimiter:
    """محدودکننده نرخ درخواست هم‌زمان برای جلوگیری از ایجاد ترافیک ناگهانی."""

    def __init__(self, rate_per_sec: float = 25.0, burst: int = 25) -> None:
        self.rate = max(0.1, float(rate_per_sec))
        self.capacity = max(1, int(burst))
        self._tokens = float(self.capacity)
        self._last_update = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = now - self._last_update
                self._last_update = now
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)

                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return

                needed = 1.0 - self._tokens
                wait_time = needed / self.rate
            await asyncio.sleep(min(wait_time, 0.25))


def build_default_rounds(alive_count: int, mode: str = "normal") -> List[RoundConfig]:
    """بر اساس تعداد گزینه‌های سالم در مرحله تاخیر، دورهای تست سرعت را می‌سازد."""
    if alive_count <= 0:
        return []

    mode_key = mode.lower().strip()
    if mode_key == "fast":
        base_plan = [
            ("light_check", 20, 256 * 1024, 1, 4.0),
            ("final_check", 6, 1024 * 1024, 1, 6.0),
        ]
    elif mode_key == "deep":
        base_plan = [
            ("stage_1_quick", 40, 256 * 1024, 1, 4.0),
            ("stage_2_mid", 15, 1024 * 1024, 2, 6.0),
            ("stage_3_heavy", 6, 3 * 1024 * 1024, 2, 10.0),
        ]
    else:  # normal
        base_plan = [
            ("stage_1_quick", 30, 256 * 1024, 1, 4.0),
            ("stage_2_mid", 10, 1024 * 1024, 1, 7.0),
            ("stage_3_heavy", 4, 2 * 1024 * 1024, 2, 9.0),
        ]

    rounds: List[RoundConfig] = []
    current_cap = alive_count
    for name, desired_keep, sample_bytes, attempts, timeout in base_plan:
        if current_cap <= 0:
            break
        actual_keep = min(desired_keep, current_cap)
        rounds.append(
            RoundConfig(
                name=name,
                keep_top=actual_keep,
                sample_bytes=sample_bytes,
                max_attempts=attempts,
                timeout=timeout,
            )
        )
        current_cap = actual_keep

    return rounds


def compute_composite_score(
    metrics: CandidateMetrics,
    weights: Optional[ScoreWeights] = None,
) -> float:
    """امتیازی بین ۰ تا ۱۰۰ بر اساس سرعت، تاخیر و پایداری محاسبه می‌کند."""
    w = weights or ScoreWeights()

    # ۱) امتیاز لگاریتمی سرعت تا بازه منطقی بیشتر برای تفکیک سرعت‌های بالا مفید باشد
    if metrics.best_mbps <= 0:
        speed_norm = 0.0
    else:
        num = math.log1p(metrics.best_mbps)
        den = math.log1p(max(1.0, w.max_reference_mbps))
        speed_norm = min(1.0, max(0.0, num / den))

    # ۲) امتیاز تاخیر: تا حد ایده‌آل امتیاز کامل و از آن به بعد به صورت خطی نزولی
    if metrics.latency_ms is None or metrics.latency_ms <= 0:
        latency_norm = 0.0
    elif metrics.latency_ms <= w.ideal_latency_ms:
        latency_norm = 1.0
    elif metrics.latency_ms >= w.max_latency_ms:
        latency_norm = 0.0
    else:
        span = w.max_latency_ms - w.ideal_latency_ms
        latency_norm = 1.0 - ((metrics.latency_ms - w.ideal_latency_ms) / span)

    # ۳) امتیاز پایداری از نسبت موفقیت تلاش‌ها
    stability_norm = min(1.0, max(0.0, metrics.success_rate))

    total_weight = max(1e-9, w.speed + w.latency + w.stability)
    weighted = (
        speed_norm * w.speed
        + latency_norm * w.latency
        + stability_norm * w.stability
    ) / total_weight

    # جریمه کوچک اگر هیچ دانلود موفقی ثبت نشده باشد
    if metrics.best_mbps <= 0:
        weighted *= 0.25

    score = round(weighted * 100.0, 2)
    metrics.score = score
    return score


# امضای توابع قابل تزریق توسط پروژه شما:
# latency_fn(target, timeout) -> Optional[latency_ms]
LatencyProbeFn = Callable[[str, float], Awaitable[Optional[float]]]

# speed_fn(target, sample_bytes, timeout) -> (transferred_bytes, elapsed_sec, ok)
SpeedProbeFn = Callable[[str, int, float], Awaitable[Tuple[int, float, bool]]]


async def run_staged_evaluation(
    targets: Iterable[str],
    latency_fn: LatencyProbeFn,
    speed_fn: SpeedProbeFn,
    *,
    mode: str = "normal",
    latency_concurrency: int = 50,
    speed_concurrency: int = 8,
    latency_timeout: float = 3.0,
    max_latency_ms: Optional[float] = 800.0,
    latency_cut_ratio: float = 0.0,
    rate_limiter: Optional[AsyncRateLimiter] = None,
    weights: Optional[ScoreWeights] = None,
    on_progress: Optional[Callable[[str, int, int], None]] = None,
) -> List[CandidateMetrics]:
    """
    اجرای کامل پایپلاین:
    ۱) تست تاخیر روی همه گزینه‌ها و حذف موارد ناموفق یا بسیار کند
    ۲) اجرای دورهای تدریجی تست سرعت و محدود کردن تعداد کاندیداها در هر دور
    ۳) محاسبه امتیاز نهایی و مرتب‌سازی نزولی
    """
    unique_targets = list(dict.fromkeys(t.strip() for t in targets if t and t.strip()))
    if not unique_targets:
        return []

    records: Dict[str, CandidateMetrics] = {
        t: CandidateMetrics(target=t) for t in unique_targets
    }
    limiter = rate_limiter or AsyncRateLimiter(rate_per_sec=40.0, burst=40)
    lat_sem = asyncio.Semaphore(max(1, latency_concurrency))

    async def _eval_latency(target: str) -> None:
        async with lat_sem:
            await limiter.acquire()
            try:
                lat = await latency_fn(target, latency_timeout)
            except Exception:
                lat = None
            records[target].latency_ms = lat

    lat_tasks = [asyncio.create_task(_eval_latency(t)) for t in unique_targets]
    done_count = 0
    total_lat = len(lat_tasks)
    for fut in asyncio.as_completed(lat_tasks):
        await fut
        done_count += 1
        if on_progress:
            on_progress("latency", done_count, total_lat)

    # فیلتر گزینه‌های پاسخ‌گو
    alive: List[str] = []
    for t in unique_targets:
        lat = records[t].latency_ms
        if lat is None or lat <= 0:
            continue
        if max_latency_ms is not None and lat > max_latency_ms:
            continue
        alive.append(t)

    alive.sort(key=lambda t: records[t].latency_ms or float("inf"))

    # حذف درصدی از انتهای لیست تاخیر در صورت نیاز
    if 0.0 < latency_cut_ratio < 1.0 and len(alive) > 1:
        cut_n = int(len(alive) * latency_cut_ratio)
        if cut_n > 0:
            alive = alive[:-cut_n]

    rounds = build_default_rounds(len(alive), mode=mode)
    speed_sem = asyncio.Semaphore(max(1, speed_concurrency))
    candidates = alive

    for r_idx, cfg in enumerate(rounds, start=1):
        pool = candidates[: cfg.keep_top]
        if not pool:
            break

        async def _eval_speed(target: str, r_cfg: RoundConfig = cfg) -> None:
            for _ in range(max(1, r_cfg.max_attempts)):
                async with speed_sem:
                    await limiter.acquire()
                    try:
                        transferred, elapsed, ok = await speed_fn(
                            target, r_cfg.sample_bytes, r_cfg.timeout
                        )
                    except Exception:
                        transferred, elapsed, ok = 0, 0.0, False
                    records[target].record_speed_sample(transferred, elapsed, ok)

        s_tasks = [asyncio.create_task(_eval_speed(t)) for t in pool]
        s_done = 0
        s_total = len(s_tasks)
        for fut in asyncio.as_completed(s_tasks):
            await fut
            s_done += 1
            if on_progress:
                on_progress(f"speed:{cfg.name} ({r_idx}/{len(rounds)})", s_done, s_total)

        # مرتب‌سازی بر اساس بهترین سرعت ثبت‌شده برای انتخاب نفرات دور بعد
        candidates = sorted(pool, key=lambda t: records[t].best_mbps, reverse=True)

    # امتیازدهی نهایی به همه گزینه‌ها
    for m in records.values():
        compute_composite_score(m, weights=weights)

    return sorted(records.values(), key=lambda m: m.score, reverse=True)


# --- مثال کاربردی ساده برای اتصال به پروژه ---
if __name__ == "__main__":
    import random

    async def sample_latency(target: str, timeout: float) -> Optional[float]:
        await asyncio.sleep(random.uniform(0.01, 0.05))
        if random.random() < 0.25:
            return None
        return round(random.uniform(25.0, 450.0), 1)

    async def sample_speed(target: str, sample_bytes: int, timeout: float) -> Tuple[int, float, bool]:
        duration = random.uniform(0.15, 0.8)
        await asyncio.sleep(duration)
        if random.random() < 0.15:
            return 0, duration, False
        effective_bytes = int(sample_bytes * random.uniform(0.4, 1.0))
        return effective_bytes, duration, True

    async def main() -> None:
        sample_ips = [f"104.16.0.{i}" for i in range(1, 31)]
        results = await run_staged_evaluation(
            sample_ips,
            sample_latency,
            sample_speed,
            mode="normal",
            latency_concurrency=20,
            speed_concurrency=5,
            on_progress=lambda stage, cur, tot: print(f"[{stage}] {cur}/{tot}"),
        )
        print("\nبرترین نتایج:")
        for item in results[:5]:
            print(
                f"  {item.target:15s} | امتیاز: {item.score:5.2f} | "
                f"سرعت: {item.best_mbps:6.2f} Mbps | تاخیر: {str(item.latency_ms):6s} ms"
            )

    asyncio.run(main())
