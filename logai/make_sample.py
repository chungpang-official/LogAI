"""Create made-up logs to test the pipeline. Never report results from these as real."""
import os, random
from datetime import datetime, timedelta

random.seed(1)
os.makedirs("logs", exist_ok=True)
for ap in (1, 2):
    t, lines = datetime(2026, 12, 1, 8), []
    for i in range(3000):
        t += timedelta(seconds=10)
        lines.append(f"{t:%b %d %H:%M:%S} ap{ap} dnsmasq: DHCPACK 10.0.0.{random.randint(2, 99)}")
        if 1500 <= i < 1540:
            lines.append(f"{t:%b %d %H:%M:%S} ap{ap} hostapd: STA aa:bb:cc:dd:ee:0{ap} disassociated reason 15")
    with open(f"logs/sample_ap{ap}.log", "w") as f:
        f.write("\n".join(lines) + "\n")
