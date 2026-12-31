"""List every file inside each device archive -> out/inventory.txt (give this to an AI).
Contents of etc/ are never shown, because settings files can hold passwords."""
import os
import config
from parse import members, sources, parse_line, mask, _decode

def main():
    os.makedirs(config.OUT_DIR, exist_ok=True)
    out = []
    for device, path in sources():
        out.append(f"\n=== {device} ===")
        for inner, data in sorted(members(path)):
            if b"\0" in data[:2000] and data[:2] != b"\x1f\x8b":
                out.append(f"{inner} | {len(data)} bytes | binary")
                continue
            try:
                lines = [l.strip() for l in _decode(data) if l.strip()]
            except OSError:
                out.append(f"{inner} | {len(data)} bytes | unreadable")
                continue
            timed = sum(1 for l in lines if parse_line(l))
            out.append(f"{inner} | {len(data)} bytes | {len(lines)} lines | {timed} with timestamps")
            if "etc" not in inner.split("/")[:-1]:
                out += [f"    > {mask(l)[:160]}" for l in lines[:2]]
    with open(f"{config.OUT_DIR}/inventory.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    print(f"Wrote {config.OUT_DIR}/inventory.txt")

if __name__ == "__main__":
    main()
