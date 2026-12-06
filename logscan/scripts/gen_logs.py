#!/usr/bin/env python3

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import random
import time

MONTHS = (
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)

BRUTE_FORCE_IPS = (
    "185.220.101.42",
    "45.155.205.99",
    "91.240.118.17",
)
SLOW_DRIP_IP = "203.0.113.77"
RESERVED_IPS = set(BRUTE_FORCE_IPS) | {SLOW_DRIP_IP}

VALID_USERS = ("deploy", "ubuntu", "ci-runner", "admin_ops", "backup")
INVALID_USERS = ("admin", "test", "postgres", "oracle", "git", "guest", "user")

CRON_COMMANDS = (
    "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)",
    "(deploy) CMD (/opt/scripts/healthcheck.sh >/dev/null 2>&1)",
    "(root) CMD (test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))",
)

SYSTEMD_EVENTS = (
    "Started Session 412 of user deploy.",
    "Removed slice User Slice of UID 1001.",
    "Starting Cleanup of Temporary Directories...",
    "Finished Cleanup of Temporary Directories.",
)


@dataclass
class AttackCampaign:
    name: str
    ip: str
    trigger_line: int
    remaining: int
    min_step: int
    max_step: int
    is_alert_expected: bool
    next_ts: int | None = None
    first_ts: int | None = None
    last_ts: int | None = None
    emitted: int = 0


def build_ip_pool(size: int = 500) -> list[str]:
    pool: list[str] = []
    seen = set(RESERVED_IPS)
    while len(pool) < size:
        a = random.randint(1, 223)
        if a == 127:
            continue
        ip = f"{a}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        if ip not in seen:
            seen.add(ip)
            pool.append(ip)
    return pool

def format_syslog_prefix(ts: int, hostname: str) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return (
        f"{MONTHS[dt.month - 1]} {dt.day:2d} "
        f"{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} {hostname} "
    )

def build_campaigns(total_lines: int) -> list[AttackCampaign]:
    if total_lines < 60:
        return []

    return [
        AttackCampaign(
            name="Brute-force #1",
            ip=BRUTE_FORCE_IPS[0],
            trigger_line=max(5, int(total_lines * 0.12)),
            remaining=14,
            min_step=1,
            max_step=2,
            is_alert_expected=True,
        ),
        AttackCampaign(
            name="Slow-drip boundary",
            ip=SLOW_DRIP_IP,
            trigger_line=max(15, int(total_lines * 0.25)),
            remaining=14,
            min_step=11,
            max_step=14,
            is_alert_expected=False,
        ),
        AttackCampaign(
            name="Brute-force #2",
            ip=BRUTE_FORCE_IPS[1],
            trigger_line=max(30, int(total_lines * 0.55)),
            remaining=13,
            min_step=1,
            max_step=3,
            is_alert_expected=True,
        ),
        AttackCampaign(
            name="Brute-force #3",
            ip=BRUTE_FORCE_IPS[2],
            trigger_line=max(45, int(total_lines * 0.80)),
            remaining=15,
            min_step=1,
            max_step=2,
            is_alert_expected=True,
        ),
    ]

def make_failed_line(prefix: str, ip: str, rng_choice, rng_randint) -> str:
    pid = rng_randint(1024, 65535)
    port = rng_randint(32768, 65535)
    if rng_randint(0, 1) == 0:
        return f"{prefix}sshd[{pid}]: Failed password for root from {ip} port {port} ssh2\n"
    user = rng_choice(INVALID_USERS)
    return f"{prefix}sshd[{pid}]: Failed password for invalid user {user} from {ip} port {port} ssh2\n"

def make_noise_line(prefix: str, ip_pool: list[str], rng_choice, rng_randint) -> str:
    kind = rng_randint(1, 10)
    pid = rng_randint(1024, 65535)

    if kind <= 3:
        user = rng_choice(VALID_USERS)
        ip = rng_choice(ip_pool)
        port = rng_randint(32768, 65535)
        return f"{prefix}sshd[{pid}]: Accepted publickey for {user} from {ip} port {port} ssh2\n"
    if kind <= 5:
        user = rng_choice(VALID_USERS)
        ip = rng_choice(ip_pool)
        port = rng_randint(32768, 65535)
        return f"{prefix}sshd[{pid}]: Disconnected from user {user} {ip} port {port}\n"
    if kind == 6:
        ip = rng_choice(ip_pool)
        port = rng_randint(32768, 65535)
        return f"{prefix}sshd[{pid}]: Connection closed by {ip} port {port} [preauth]\n"
    if kind <= 8:
        cmd = rng_choice(CRON_COMMANDS)
        return f"{prefix}CRON[{pid}]: {cmd}\n"
    if kind == 9:
        ev = rng_choice(SYSTEMD_EVENTS)
        return f"{prefix}systemd[1]: {ev}\n"
    return (
        f"{prefix}sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; "
        f"USER=root ; COMMAND=/usr/bin/systemctl status ssh\n"
    )

def generate_logs(output_path: Path, total_lines: int, seed: int | None, hostname: str) -> None:
    if seed is not None:
        random.seed(seed)

    t0 = time.perf_counter()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    ip_pool = build_ip_pool(500)
    campaigns = build_campaigns(total_lines)

    current_ts = int(datetime(2026, 11, 9, 23, 55, 0, tzinfo=timezone.utc).timestamp())
    cached_ts = -1
    cached_prefix = ""

    tick_probability = 0.40 if total_lines <= 10_000 else 0.15

    rng_choice = random.choice
    rng_randint = random.randint
    rng_random = random.random

    stats_noise = 0
    stats_single_fail = 0
    stats_campaign_fail = 0

    with output_path.open("w", encoding="utf-8", buffering=1024 * 1024) as f:
        for line_idx in range(total_lines):
            for camp in campaigns:
                if camp.next_ts is None and line_idx == camp.trigger_line:
                    camp.next_ts = current_ts

            due_camp: AttackCampaign | None = None
            for camp in campaigns:
                if camp.remaining > 0 and camp.next_ts is not None and camp.next_ts <= current_ts:
                    if due_camp is None or camp.next_ts < due_camp.next_ts:
                        due_camp = camp

            if due_camp is not None:
                event_ts = due_camp.next_ts
                if event_ts != cached_ts:
                    cached_ts = event_ts
                    cached_prefix = format_syslog_prefix(event_ts, hostname)

                f.write(make_failed_line(cached_prefix, due_camp.ip, rng_choice, rng_randint))

                if due_camp.first_ts is None:
                    due_camp.first_ts = event_ts
                due_camp.last_ts = event_ts
                due_camp.emitted += 1
                due_camp.remaining -= 1
                stats_campaign_fail += 1

                if due_camp.remaining > 0:
                    due_camp.next_ts = event_ts + rng_randint(due_camp.min_step, due_camp.max_step)
                continue

            if rng_random() < tick_probability:
                current_ts += 1

            if current_ts != cached_ts:
                cached_ts = current_ts
                cached_prefix = format_syslog_prefix(current_ts, hostname)

            if rng_randint(1, 100) <= 74:
                f.write(make_noise_line(cached_prefix, ip_pool, rng_choice, rng_randint))
                stats_noise += 1
            else:
                ip = rng_choice(ip_pool)
                f.write(make_failed_line(cached_prefix, ip, rng_choice, rng_randint))
                stats_single_fail += 1

    elapsed = time.perf_counter() - t0
    size_mb = os.path.getsize(output_path) / (1024 * 1024)

    print(f"Generated file: {output_path} ({size_mb:.2f} MB, {total_lines:,} lines) in {elapsed:.2f} s")
    print(f"Distribution: noise={stats_noise:,} | single failures={stats_single_fail:,} | attacks={stats_campaign_fail:,}")
    if campaigns:
        print("\nReference anomalies (ground truth for detector.c):")
        for camp in campaigns:
            span = (camp.last_ts - camp.first_ts) if (camp.first_ts and camp.last_ts) else 0
            verdict = "ALERT (threshold exceeded)" if camp.is_alert_expected else "OK (evicted from the 60-second window)"
            print(
                f"  - {camp.name:<20} | IP: {camp.ip:<15} | "
                f"attempts: {camp.emitted:2d} in {span:3d}s -> {verdict}"
            )

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Synthetic /var/log/auth.log generator for testing parser.c and detector.c"
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("sample.log"),
        help="Output file path (default: sample.log)",
    )
    parser.add_argument(
        "-n", "--lines",
        type=int,
        default=1000,
        help="Number of lines to generate (default: 1000; 15000000 for ~1 GB)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Random seed for reproducible logs",
    )
    parser.add_argument(
        "--hostname",
        type=str,
        default="prod-gw-01",
        help="Hostname in the syslog header (default: prod-gw-01)",
    )
    return parser.parse_args()

if __name__ == "__main__":
    args = parse_args()
    generate_logs(args.output, args.lines, args.seed, args.hostname)