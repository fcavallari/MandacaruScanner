"""Fixed-window rate limiter: counts per window, retry-after, and Redis failures."""
import pytest


def test_hit_allows_up_to_the_limit_then_reports_retry_after():
    from mandacaru.src.ratelimit import MemoryCounter, hit

    counter = MemoryCounter()
    results = [hit(counter, "client-a", limit=3, window_s=60, now=120.0) for _ in range(4)]
    assert results == [None, None, None, 60]


def test_a_new_window_starts_fresh():
    from mandacaru.src.ratelimit import MemoryCounter, hit

    counter = MemoryCounter()
    for _ in range(4):
        hit(counter, "client-a", limit=3, window_s=60, now=120.0)
    assert hit(counter, "client-a", limit=3, window_s=60, now=180.0) is None


def test_retry_after_counts_down():
    from mandacaru.src.ratelimit import MemoryCounter, hit

    counter = MemoryCounter()
    for _ in range(3):
        hit(counter, "client-a", limit=3, window_s=60, now=150.0)
    assert hit(counter, "client-a", limit=3, window_s=60, now=150.0) == 30


def test_peek_reads_the_count_without_adding_to_it():
    from mandacaru.src.ratelimit import MemoryCounter, hit, peek

    counter = MemoryCounter()
    assert peek(counter, "client-a", window_s=60, now=120.0) == 0
    hit(counter, "client-a", limit=3, window_s=60, now=120.0)
    hit(counter, "client-a", limit=3, window_s=60, now=130.0)
    assert peek(counter, "client-a", window_s=60, now=140.0) == 2
    assert peek(counter, "client-a", window_s=60, now=140.0) == 2


def test_redis_errors_become_limit_unavailable():
    from mandacaru.src.ratelimit import LimitUnavailable, RedisCounter, hit, peek

    counter = RedisCounter("redis://127.0.0.1:1/0")
    with pytest.raises(LimitUnavailable):
        hit(counter, "client-a", limit=3, window_s=60, now=120.0)
    with pytest.raises(LimitUnavailable):
        peek(counter, "client-a", window_s=60, now=120.0)
