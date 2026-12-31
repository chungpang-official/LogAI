"""List selected log files and safe previews in out/inventory.txt."""
import os
import config
from parse import dump_date, members, sources, parse_line, mask, _decode

def main():
    os.makedirs(config.OUT_DIR, exist_ok=True)
    out = []
    for device, path in sources():
        out.append(f"\n=== {device} ===")
        anchor = dump_date(path)
        for inner, data in members(path):
            if b"\0" in data[:2000]:
                out.append(f"{inner} | {len(data)} bytes | binary")
                continue
            try:
                lines = [l.strip() for l in _decode(data) if l.strip()]
            except (OSError, EOFError):
                out.append(f"{inner} | {len(data)} bytes | unreadable")
                continue
            timed = 0
            previous = None
            for line in lines:
                parsed = parse_line(line, anchor, previous)
                if parsed:
                    previous = parsed[0]
                    timed += 1
            out.append(f"{inner} | {len(data)} bytes | {len(lines)} lines | {timed} with timestamps")
            out += [f"    > {mask(l)[:160]}" for l in lines[:2]]
    with open(f"{config.OUT_DIR}/inventory.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print(f"Wrote {config.OUT_DIR}/inventory.txt")

if __name__ == "__main__":
    main()
