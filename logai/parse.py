"""Step 1: raw log files -> out/events.csv (one row per log line)."""
import csv, gzip, io, os, re, tarfile, zipfile
from datetime import datetime
import config

MON = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
TIME_FORMATS = [  # (regex, strptime format). Add your own here if lines fail to parse.
    (rf"(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) )?({MON}\s+\d+ \d\d:\d\d:\d\d \d{{4}})", "%b %d %H:%M:%S %Y"),
    (rf"({MON}\s+\d+ \d\d:\d\d:\d\d)", "%Y %b %d %H:%M:%S"),
    (r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?", "%Y-%m-%d %H:%M:%S"),
]
TIME_FORMATS = [(re.compile(r"^(?:<\d+>)?\s*" + rx), fmt) for rx, fmt in TIME_FORMATS]

MASKS = [(re.compile(p), r) for p, r in [
    (r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", "<MAC>"),
    (r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "<IP>"),
    (r"(?i)\b(ssid|user(?:name)?|password|passwd|psk|key|serial|hostname)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)", r"\1\2<HIDDEN>"),
    (r"\b0x[0-9A-Fa-f]+\b", "<HEX>"),
    (r"(?i)\b((?:option\s+)?(?:ssid|password|passwd|psk|key|secret|wpa_passphrase))(\s+)('[^']*'|\"[^\"]*\")", r"\1\2<HIDDEN>"),
]]
# Mask numbers, but keep WiFi reason/status codes because they matter for diagnosis
NUM = re.compile(r"(?i)((?:reason|status)(?:[ _]?code)?[ =:]+\d+)|\d+")
BAD = re.compile(r"(?i)error|fail|timeout|disconnect|deauth|disassoc|drop|reboot|panic|crash|warn|denied|down\b")

def mask(msg):
    for rx, rep in MASKS:
        msg = rx.sub(rep, msg)
    return msg

def template(msg):
    return NUM.sub(lambda m: m.group(1) or "<N>", mask(msg))[:300]

def parse_line(line):
    """Return (datetime, message) or None if the timestamp is not recognised."""
    for rx, fmt in TIME_FORMATS:
        m = rx.match(line)
        if not m:
            continue
        stamp = " ".join(m.group(1).replace("T", " ").split())
        if fmt.startswith("%Y %b"):
            stamp = f"{config.YEAR} {stamp}"
        try:
            return datetime.strptime(stamp, fmt), line[m.end():].strip()
        except ValueError:
            return None
    return None

def _text(b):
    return io.TextIOWrapper(b, encoding="utf-8", errors="replace")

def _decode(data):
    if data[:2] == b"\x1f\x8b":  # rotated logs are often gzipped
        data = gzip.decompress(data)
    return io.StringIO(data.decode("utf-8", errors="replace"))

def members(path):
    """Yield (inner path, bytes) for a tar, zip, folder or single file."""
    if os.path.isdir(path):
        for d, _, names in os.walk(path):
            for n in names:
                full = os.path.join(d, n)
                if os.path.isfile(full) and not os.path.islink(full):
                    with open(full, "rb") as f:
                        yield os.path.relpath(full, path).replace(os.sep, "/"), f.read()
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            for m in t:
                if m.isfile():
                    yield m.name, t.extractfile(m).read()
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.endswith("/"):
                    yield n, z.read(n)
    else:
        with open(path, "rb") as f:
            yield os.path.basename(path), f.read()

def sources():
    """Each item directly inside logs/ is one device (AP)."""
    for n in sorted(os.listdir(config.LOG_DIR)):
        if not n.startswith("."):
            yield n, os.path.join(config.LOG_DIR, n)

def main():
    os.makedirs(config.OUT_DIR, exist_ok=True)
    failed_path = os.path.join(config.OUT_DIR, "unparsed.txt")
    with open(os.path.join(config.OUT_DIR, "events.csv"), "w", newline="", encoding="utf-8") as out, \
         open(failed_path, "w", encoding="utf-8") as failed:
        w = csv.writer(out)
        w.writerow(["time", "device", "bad", "template", "message"])
        for device, path in sources():
            ok = total = 0
            first = last = None
            single = os.path.isfile(path) and not (tarfile.is_tarfile(path) or zipfile.is_zipfile(path))
            for inner, data in members(path):
                if not single and not re.search(config.LOG_FILES, inner):
                    continue
                print(f"  reading {device} -> {inner}")
                for line in _decode(data):
                    line = line.strip()
                    if not line:
                        continue
                    total += 1
                    parsed = parse_line(line)
                    if not parsed:
                        failed.write(f"{device}: {mask(line)}\n")
                        continue
                    when, msg = parsed
                    ok += 1
                    first = min(first or when, when)
                    last = max(last or when, when)
                    t = template(msg)
                    w.writerow([when.isoformat(sep=" "), device, int(bool(BAD.search(t))), t, mask(msg)])
            print(f"{device}: {ok}/{total} lines parsed ({ok / max(total, 1):.1%}), {first} to {last}")

if __name__ == "__main__":
    main()
