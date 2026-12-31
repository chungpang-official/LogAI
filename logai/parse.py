"""Step 1: safely unpack selected AP logs in memory and write parsed events."""
import collections
import csv
import gzip
import io
import ipaddress
import os
import random
import re
import sys
import tarfile
import zipfile
from datetime import date, datetime, timezone

import config

MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
WEEKDAY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
PREFIX = r"^(?:<\d+>)?\s*"
SYSLOG_YEAR = re.compile(
    PREFIX + rf"(?:(?:{WEEKDAY}) )?(?P<stamp>{MONTH}\s+\d{{1,2}}\s+\d\d:\d\d:\d\d\s+\d{{4}})"
)
SLASH_TIME = re.compile(
    r"^(?:<\d+>)?\s*(?P<stamp>\d{4}/\d\d/\d\d\s+\d\d:\d\d:\d\d(?:\.\d+)?)"
)
UPTIME_TIME = re.compile(r"^(?:<\d+>)?\s*\[\s*\d+(?:\.\d+)?\]\s*")
SYSLOG_NO_YEAR = re.compile(
    PREFIX + rf"(?:(?:{WEEKDAY}) )?(?P<stamp>{MONTH}\s+\d{{1,2}}\s+\d\d:\d\d:\d\d)"
)
SYSLOG_TZ_YEAR = re.compile(
    PREFIX
    + rf"(?:(?:{WEEKDAY}) )?(?P<month>{MONTH})\s+(?P<day>\d{{1,2}})\s+"
    + r"(?P<hour>\d\d):(?P<minute>\d\d):(?P<second>\d\d)\s+"
    + r"(?P<zone>UTC|GMT|[A-Z]{2,5}|[+-]\d\d:?\d\d)\s+(?P<year>\d{4})"
)
ISO_TIME = re.compile(
    r"^(?:<\d+>)?\s*(?P<stamp>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d"
    r"(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
)

MASKS = [
    (re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), "<MAC>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (
        re.compile(
            r"(?i)\b(ssid|essid|user(?:name)?|radius[_ -]?username|password|passwd|"
            r"passphrase|psk|secret|key)\s*\(\s*([^)]*)\)"
        ),
        r"\1(<HIDDEN>)",
    ),
    (
        re.compile(
            r"""(?i)(["'](?:ssid|essid|user(?:name)?|radius[_ -]?username|password|passwd|"""
            r"""passphrase|psk|secret|key)["']\s*:\s*)("[^"]*"|'[^']*'|[^,\s}]+)"""
        ),
        r'\1"<HIDDEN>"',
    ),
    (
        re.compile(
            r"(?i)(wpa_passphrase|radius[_ -]?username|username|user_name|user-id|"
            r"password|passwd|passphrase|ssid|user|psk|secret|serial|hostname)"
            r"(\s*[=:]\s*|\s+)"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
        ),
        r"\1\2<HIDDEN>",
    ),
    (
        re.compile(r"(?i)\b((?:option\s+)?(?:ssid|password|passwd|psk|key|secret|wpa_passphrase))(\s*[=:]\s*|\s+)('[^']*'|\"[^\"]*\"|[^\s,;]+)"),
        r"\1\2<HIDDEN>",
    ),
    (re.compile(r"\b0x[0-9A-Fa-f]+\b"), "<HEX>"),
]
IPV6_TOKEN = re.compile(r"(?<![\w:])([0-9A-Fa-f:]{2,}(?:%[\w.-]+)?)(?![\w:])")
NUM = re.compile(r"(?i)((?:reason|status)(?:[ _]?code)?[ =:]+\d+)|\d+")
BAD = re.compile(r"(?i)error|fail|timeout|disconnect|deauth|disassoc|drop|reboot|panic|crash|warn|denied|down\b")
ALLOWED_ROOTS = ("etc/log/", "var/log/")
EXCLUDED_NAMES = {"lastlog", "wtmp"}
EXCLUDED_PREFIXES = ("ping_", "rstat", "sysstatus", "panicstatus", "panicwithoffload")
CLOCK_SKEW_DAYS = 365
SAMPLE_SIZE = 200
MAX_NESTING = 8


def mask(msg):
    for rx, replacement in MASKS:
        msg = rx.sub(replacement, msg)

    def mask_ipv6(match):
        token = match.group(1)
        candidate = token.split("%", 1)[0]
        try:
            return "<IP>" if ipaddress.ip_address(candidate).version == 6 else token
        except ValueError:
            return token

    return IPV6_TOKEN.sub(mask_ipv6, msg)


def template(msg):
    return NUM.sub(lambda match: match.group(1) or "<N>", mask(msg))[:300]


def _normal_path(path):
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def _skip_reason(path):
    parts = [_normal_path(part) for part in path.split("!")]
    joined = "/".join(parts).lower()
    if re.search(r"(?:^|/)etc/(?:config|awrt)(?:/|$)", joined):
        return "protected path; contents not read"
    if any(
        re.match(r"(?i)^configs.*\.(?:tar|tar\.gz|tgz)$", part.rsplit("/", 1)[-1])
        for part in parts
    ):
        return "CONFIGS archive; contents not read"

    outer_path = parts[0]
    if not outer_path.startswith(ALLOWED_ROOTS):
        return "outside etc/log/ and var/log/"

    leaf = parts[-1].rsplit("/", 1)[-1].lower()
    if leaf in EXCLUDED_NAMES:
        return f"excluded {leaf}"
    if leaf.startswith(EXCLUDED_PREFIXES):
        return f"excluded {leaf.split('.', 1)[0]}"
    return None


def _record_skip(skipped, device, path, reason):
    if skipped is not None:
        skipped.append({"device": device, "path": path, "reason": reason})


def _warn_corrupt(skipped, device, path, exc):
    message = f"WARNING: skipping unreadable archive member {device}: {path}: {exc}"
    print(message, file=sys.stderr)
    _record_skip(skipped, device, path, f"corrupt or unreadable: {exc}")


def _extract_nested(path, data, device, skipped, depth=0):
    if depth > MAX_NESTING:
        _record_skip(skipped, device, path, f"nested archive depth exceeds {MAX_NESTING}")
        return
    reason = _skip_reason(path)
    if reason:
        _record_skip(skipped, device, path, reason)
        return

    if data.startswith(b"\x1f\x8b"):
        try:
            decompressed = gzip.decompress(data)
        except (OSError, EOFError) as exc:
            _warn_corrupt(skipped, device, path, exc)
            return
        yield from _extract_nested(path, decompressed, device, skipped, depth + 1)
        return

    try:
        nested_tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except tarfile.ReadError as exc:
        if path.lower().endswith((".tar", ".tgz", ".tar.gz")):
            _warn_corrupt(skipped, device, path, exc)
        else:
            yield path, data
        return

    with nested_tar:
        for member in nested_tar:
            if not member.isfile():
                continue
            nested_path = f"{path}!{member.name}"
            reason = _skip_reason(nested_path)
            if reason:
                _record_skip(skipped, device, nested_path, reason)
                continue
            try:
                fileobj = nested_tar.extractfile(member)
                if fileobj is None:
                    _warn_corrupt(skipped, device, nested_path, "unable to extract member")
                    continue
                nested_data = fileobj.read()
            except (OSError, EOFError, tarfile.TarError) as exc:
                _warn_corrupt(skipped, device, nested_path, exc)
                continue
            yield from _extract_nested(nested_path, nested_data, device, skipped, depth + 1)


def iter_members(path, skipped=None):
    """Yield only selected log files; excluded/protected members are never extracted."""
    device = os.path.basename(path)
    if os.path.isdir(path):
        for directory, _, filenames in os.walk(path):
            for filename in filenames:
                full_path = os.path.join(directory, filename)
                if os.path.islink(full_path) or not os.path.isfile(full_path):
                    continue
                inner = os.path.relpath(full_path, path).replace(os.sep, "/")
                reason = _skip_reason(inner)
                if reason:
                    _record_skip(skipped, device, inner, reason)
                    continue
                try:
                    with open(full_path, "rb") as stream:
                        data = stream.read()
                except OSError as exc:
                    _warn_corrupt(skipped, device, inner, exc)
                    continue
                yield from _extract_nested(inner, data, device, skipped)
        return

    if tarfile.is_tarfile(path):
        try:
            archive = tarfile.open(path, mode="r:*")
        except (OSError, EOFError, tarfile.TarError) as exc:
            _warn_corrupt(skipped, device, path, exc)
            return
        with archive:
            for member in archive:
                if not member.isfile():
                    continue
                reason = _skip_reason(member.name)
                if reason:
                    _record_skip(skipped, device, member.name, reason)
                    continue
                try:
                    fileobj = archive.extractfile(member)
                    if fileobj is None:
                        _warn_corrupt(skipped, device, member.name, "unable to extract member")
                        continue
                    data = fileobj.read()
                except (OSError, EOFError, tarfile.TarError) as exc:
                    _warn_corrupt(skipped, device, member.name, exc)
                    continue
                yield from _extract_nested(member.name, data, device, skipped)
        return

    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as archive:
                for name in archive.namelist():
                    if name.endswith("/"):
                        continue
                    reason = _skip_reason(name)
                    if reason:
                        _record_skip(skipped, device, name, reason)
                        continue
                    try:
                        data = archive.read(name)
                    except (OSError, EOFError, zipfile.BadZipFile) as exc:
                        _warn_corrupt(skipped, device, name, exc)
                        continue
                    yield from _extract_nested(name, data, device, skipped)
        except (OSError, zipfile.BadZipFile) as exc:
            _warn_corrupt(skipped, device, path, exc)
        return

    _record_skip(skipped, device, path, "not a supported support-dump archive")


def members(path):
    yield from iter_members(path)


def sources():
    """Return one LOGS support archive per AP; ignore unrelated files in logs/."""
    for name in sorted(os.listdir(config.LOG_DIR)):
        if name.startswith("LOGS-") and name.endswith(".tar.gz"):
            yield _device_name(name), os.path.join(config.LOG_DIR, name)


def _device_name(filename):
    match = re.match(r"LOGS-([^-]+)", filename)
    return match.group(1) if match else filename


def dump_date(path):
    """Read the CONFIGS filename date from archive metadata only."""
    date_matches = []
    try:
        if tarfile.is_tarfile(path):
            with tarfile.open(path, mode="r:*") as archive:
                names = (member.name for member in archive if member.isfile())
                for name in names:
                    match = re.search(r"CONFIGS.*?(\d{4}-\d{2}-\d{2})", name, re.I)
                    if match:
                        try:
                            date_matches.append(date.fromisoformat(match.group(1)))
                        except ValueError:
                            continue
        elif zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                for name in archive.namelist():
                    match = re.search(r"CONFIGS.*?(\d{4}-\d{2}-\d{2})", name, re.I)
                    if match:
                        try:
                            date_matches.append(date.fromisoformat(match.group(1)))
                        except ValueError:
                            continue
    except (OSError, EOFError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print(f"WARNING: could not read archive metadata for {path}: {exc}", file=sys.stderr)
    return date_matches[0] if date_matches else None


def _yearless_datetime(stamp, anchor, previous):
    match = re.fullmatch(rf"({MONTH})\s+(\d{{1,2}})\s+(\d\d):(\d\d):(\d\d)", stamp)
    if not match:
        return None
    month = datetime.strptime(match.group(1), "%b").month
    month_day_time = (
        month,
        int(match.group(2)),
        int(match.group(3)),
        int(match.group(4)),
        int(match.group(5)),
    )
    if previous and previous.month == 12 and month == 1:
        years = [previous.year + 1]
    elif previous:
        years = range(previous.year - 1, previous.year + 2)
    elif anchor:
        years = range(anchor.year - 1, anchor.year + 2)
    else:
        return None

    candidates = []
    for year in years:
        try:
            candidates.append(datetime(year, *month_day_time))
        except ValueError:
            continue
    if not candidates:
        return None
    target = previous or datetime.combine(anchor, datetime.min.time())
    return min(candidates, key=lambda candidate: abs(candidate - target))


def _timestamp(line, anchor, previous):
    match = ISO_TIME.match(line)
    if match:
        stamp = match.group("stamp").replace(",", ".")
        if stamp.endswith("Z"):
            stamp = stamp[:-1] + "+00:00"
        if re.search(r"[+-]\d{4}$", stamp):
            stamp = stamp[:-2] + ":" + stamp[-2:]
        try:
            parsed = datetime.fromisoformat(stamp)
        except ValueError:
            return None
        if parsed.tzinfo:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed

    match = SLASH_TIME.match(line)
    if match:
        stamp = match.group("stamp")
        try:
            return datetime.strptime(stamp, "%Y/%m/%d %H:%M:%S.%f" if "." in stamp else "%Y/%m/%d %H:%M:%S")
        except ValueError:
            return None

    match = SYSLOG_YEAR.match(line)
    if match:
        try:
            return datetime.strptime(match.group("stamp"), "%b %d %H:%M:%S %Y")
        except ValueError:
            return None

    match = SYSLOG_TZ_YEAR.match(line)
    if match:
        try:
            month = datetime.strptime(match.group("month"), "%b").month
            return datetime(
                int(match.group("year")),
                month,
                int(match.group("day")),
                int(match.group("hour")),
                int(match.group("minute")),
                int(match.group("second")),
            )
        except ValueError:
            return None

    match = SYSLOG_NO_YEAR.match(line)
    if match:
        try:
            return _yearless_datetime(match.group("stamp"), anchor, previous)
        except ValueError:
            return None
    return None


def parse_line(line, anchor=None, previous=None):
    """Return (datetime, message), or None if the timestamp is not recognized."""
    when = _timestamp(line, anchor, previous)
    if when is None:
        return None
    match = (
        ISO_TIME.match(line)
        or SLASH_TIME.match(line)
        or SYSLOG_YEAR.match(line)
        or SYSLOG_TZ_YEAR.match(line)
        or SYSLOG_NO_YEAR.match(line)
    )
    return when, line[match.end():].strip()


def _decode(data):
    return io.StringIO(data.decode("utf-8", errors="replace"))


def _is_text(data):
    return b"\0" not in data[:2000]


def _format_signature(line):
    cleaned = mask(line).strip()
    if ISO_TIME.match(cleaned):
        return "ISO-like timestamp (unrecognized or invalid)"
    if SLASH_TIME.match(cleaned):
        return "slash-separated date/time (unrecognized or invalid)"
    if SYSLOG_YEAR.match(cleaned):
        return "syslog month/day/time/year (unrecognized or invalid)"
    if SYSLOG_TZ_YEAR.match(cleaned):
        return "syslog month/day/time/timezone/year (unrecognized or invalid)"
    if SYSLOG_NO_YEAR.match(cleaned):
        return "syslog month/day/time without year (unrecognized or invalid)"
    if UPTIME_TIME.match(cleaned):
        return "boot-relative uptime timestamp (no wall-clock date)"
    if re.match(r"^(?:\.\s*)?\d{2}[.:]\d{2}(?:[.:]\d{2})?(?:\s|$)", cleaned):
        return "time-of-day only (no calendar date)"
    if re.match(r"^(?:<\d+>)?\s*\d{9,}(?:\.\d+)?\b", cleaned):
        return "epoch timestamp"
    signature = re.sub(r"\d+", "<N>", cleaned[:100])
    return f"unrecognized prefix: {signature or '(empty)'}"


def _write_csv(path, columns, rows):
    with open(path, "w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def _write_skipped(path, rows):
    unique = {}
    for row in rows:
        unique[(row["device"], row["path"], row["reason"])] = row
    _write_csv(
        path,
        ["device", "path", "reason"],
        sorted(unique.values(), key=lambda row: (row["device"], row["path"], row["reason"])),
    )


def _write_overlaps(path, summaries):
    rows = []
    for left_index, left in enumerate(summaries):
        if not left["first_time"] or not left["last_time"]:
            continue
        left_start = datetime.fromisoformat(left["first_time"])
        left_end = datetime.fromisoformat(left["last_time"])
        for right in summaries[left_index + 1:]:
            if not right["first_time"] or not right["last_time"]:
                continue
            right_start = datetime.fromisoformat(right["first_time"])
            right_end = datetime.fromisoformat(right["last_time"])
            start = max(left_start, right_start)
            end = min(left_end, right_end)
            rows.append({
                "device_a": left["device"],
                "device_b": right["device"],
                "overlaps": start <= end,
                "overlap_start": start.isoformat(sep=" ") if start <= end else "",
                "overlap_end": end.isoformat(sep=" ") if start <= end else "",
                "overlap_minutes": round((end - start).total_seconds() / 60, 1) if start <= end else 0,
            })
    _write_csv(
        path,
        ["device_a", "device_b", "overlaps", "overlap_start", "overlap_end", "overlap_minutes"],
        rows,
    )


def main():
    os.makedirs(config.OUT_DIR, exist_ok=True)
    event_path = os.path.join(config.OUT_DIR, "events.csv")
    unparsed_path = os.path.join(config.OUT_DIR, "unparsed.txt")
    formats_path = os.path.join(config.OUT_DIR, "unparsed_formats.csv")
    summary_path = os.path.join(config.OUT_DIR, "parse_summary.csv")
    skipped_path = os.path.join(config.OUT_DIR, "skipped_files.csv")
    overlap_path = os.path.join(config.OUT_DIR, "ap_overlap.csv")
    sample_path = os.path.join(config.OUT_DIR, "sample_200.csv")

    summaries = []
    skipped = []
    format_counts = collections.Counter()
    format_examples = collections.defaultdict(list)
    sample_by_device = collections.defaultdict(list)
    sample_seen_by_device = collections.Counter()
    randomizer = random.Random(42)
    source_list = list(sources())
    base_sample_limit, extra_sample_rows = divmod(SAMPLE_SIZE, max(len(source_list), 1))
    sample_limits = {
        device: base_sample_limit + (index < extra_sample_rows)
        for index, (device, _) in enumerate(source_list)
    }

    with open(event_path, "w", newline="", encoding="utf-8") as event_file, \
         open(unparsed_path, "w", encoding="utf-8") as unparsed_file:
        writer = csv.writer(event_file)
        writer.writerow(["time", "device", "bad", "template", "message", "clock_suspect"])

        for device, archive_path in source_list:
            anchor = dump_date(archive_path)
            total_lines = unique_lines = parsed_count = duplicate_count = 0
            clock_flagged = 0
            first = last = observed_first = observed_last = None
            prior_max_counts = collections.Counter()

            for source, data in iter_members(archive_path, skipped):
                if not _is_text(data):
                    _record_skip(skipped, device, source, "binary member; not parsed")
                    continue

                occurrences = collections.Counter()
                previous = None
                for raw_line in _decode(data):
                    raw = raw_line.rstrip("\r\n")
                    line = raw.strip()
                    if not line:
                        continue
                    total_lines += 1
                    parsed = parse_line(line, anchor, previous)
                    if parsed:
                        when, message = parsed
                        previous = when
                    else:
                        when, message = None, ""

                    occurrences[line] += 1
                    if occurrences[line] <= prior_max_counts[line]:
                        duplicate_count += 1
                        continue

                    unique_lines += 1
                    if not parsed:
                        unparsed_file.write(f"{device}: {mask(line)}\n")
                        signature = (device, _format_signature(line))
                        format_counts[signature] += 1
                        if len(format_examples[signature]) < 3:
                            format_examples[signature].append(mask(line)[:180])
                        continue

                    parsed_count += 1
                    observed_first = min(observed_first, when) if observed_first else when
                    observed_last = max(observed_last, when) if observed_last else when
                    clock_suspect = bool(
                        anchor and abs((when.date() - anchor).days) > CLOCK_SKEW_DAYS
                    )
                    if clock_suspect:
                        clock_flagged += 1
                    else:
                        first = min(first, when) if first else when
                        last = max(last, when) if last else when

                    safe_message = mask(message)
                    safe_template = template(message)
                    writer.writerow([
                        when.isoformat(sep=" "),
                        device,
                        int(bool(BAD.search(safe_template))),
                        safe_template,
                        safe_message,
                        int(clock_suspect),
                    ])

                    sample_seen_by_device[device] += 1
                    sample_row = {
                        "time": when.isoformat(sep=" "),
                        "device": device,
                        "source": source,
                        "raw_line": raw,
                    }
                    device_sample = sample_by_device[device]
                    sample_limit = sample_limits[device]
                    if len(device_sample) < sample_limit:
                        device_sample.append(sample_row)
                    else:
                        replacement = randomizer.randrange(sample_seen_by_device[device])
                        if replacement < sample_limit:
                            device_sample[replacement] = sample_row

                for line, count in occurrences.items():
                    prior_max_counts[line] = max(prior_max_counts[line], count)

            summary = {
                "device": device,
                "config_date": anchor.isoformat() if anchor else "",
                "source_lines": total_lines,
                "duplicate_lines_removed": duplicate_count,
                "unique_lines": unique_lines,
                "parsed_events": parsed_count,
                "parse_rate_percent": round(parsed_count * 100 / max(unique_lines, 1), 2),
                "first_time": first.isoformat(sep=" ") if first else "",
                "last_time": last.isoformat(sep=" ") if last else "",
                "observed_first_time": observed_first.isoformat(sep=" ") if observed_first else "",
                "observed_last_time": observed_last.isoformat(sep=" ") if observed_last else "",
                "clock_suspect_events_over_365d_from_config_date": clock_flagged,
            }
            summaries.append(summary)
            print(
                f"{device}: {parsed_count}/{unique_lines} unique lines parsed "
                f"({summary['parse_rate_percent']:.2f}%), {first} to {last}; "
                f"removed {duplicate_count} cross-file duplicate lines; "
                f"{clock_flagged} timestamps >{CLOCK_SKEW_DAYS} days from CONFIGS date"
            )

    _write_csv(
        summary_path,
        [
            "device", "config_date", "source_lines", "duplicate_lines_removed", "unique_lines",
            "parsed_events", "parse_rate_percent", "first_time", "last_time",
            "observed_first_time", "observed_last_time",
            "clock_suspect_events_over_365d_from_config_date",
        ],
        summaries,
    )
    _write_csv(
        formats_path,
        ["device", "format", "count", "masked_examples"],
        [
            {
                "device": key[0],
                "format": key[1],
                "count": count,
                "masked_examples": " || ".join(format_examples[key]),
            }
            for key, count in format_counts.most_common()
        ],
    )
    _write_skipped(skipped_path, skipped)
    _write_overlaps(overlap_path, summaries)
    sample = [
        row
        for device, _ in source_list
        for row in sample_by_device[device]
    ]
    _write_csv(sample_path, ["time", "device", "source", "raw_line"], sample)

    print(f"Wrote {event_path}, {summary_path}, {formats_path}, {skipped_path}, {overlap_path}")
    print(f"Wrote {len(sample)} random parsed rows with raw lines to {sample_path}")
    print("Most common unparsed formats by AP:")
    for device in sorted(summary["device"] for summary in summaries):
        print(f"  {device}:")
        shown = 0
        for (format_device, signature), count in format_counts.most_common():
            if format_device == device:
                print(f"    {count}: {signature}")
                shown += 1
                if shown == 5:
                    break
    print("AP time-range overlaps:")
    overlap_found = False
    for row in _overlap_rows(summaries):
        if row["overlaps"]:
            overlap_found = True
            print(f"  {row['device_a']} with {row['device_b']}: {row['overlap_start']} to {row['overlap_end']}")
    if not overlap_found:
        print("  None; downstream analysis must remain per-AP.")


def _overlap_rows(summaries):
    rows = []
    for left_index, left in enumerate(summaries):
        if not left["first_time"] or not left["last_time"]:
            continue
        left_start = datetime.fromisoformat(left["first_time"])
        left_end = datetime.fromisoformat(left["last_time"])
        for right in summaries[left_index + 1:]:
            if not right["first_time"] or not right["last_time"]:
                continue
            right_start = datetime.fromisoformat(right["first_time"])
            right_end = datetime.fromisoformat(right["last_time"])
            start, end = max(left_start, right_start), min(left_end, right_end)
            rows.append({
                "device_a": left["device"],
                "device_b": right["device"],
                "overlaps": start <= end,
                "overlap_start": start.isoformat(sep=" ") if start <= end else "",
                "overlap_end": end.isoformat(sep=" ") if start <= end else "",
            })
    return rows


if __name__ == "__main__":
    main()
