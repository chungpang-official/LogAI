import csv
import contextlib
import gzip
import io
import os
import tarfile
import tempfile
import unittest
from datetime import date
from unittest.mock import patch

import config
import parse


def tar_bytes(files, mode="w"):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as archive:
        for name, content in files:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return output.getvalue()


class ParseTests(unittest.TestCase):
    def test_yearless_timestamp_uses_dump_date_and_rolls_over(self):
        anchor = date(2026, 12, 31)
        december = parse.parse_line("Dec 31 23:59:58 host: event", anchor)
        january = parse.parse_line("Jan  1 00:00:02 host: event", anchor, december[0])

        self.assertEqual(december[0].isoformat(sep=" "), "2026-12-31 23:59:58")
        self.assertEqual(january[0].isoformat(sep=" "), "2027-01-01 00:00:02")

    def test_mask_hides_sensitive_values_and_network_identifiers(self):
        original = (
            'ssid="Guest WiFi" username=alice password=secret key=abc '
            "radius_username (guest_account) ssid(AAA_test_AP_portal_test) "
            '"username":"json_user" aa:bb:cc:dd:ee:ff 192.0.2.3 2001:db8::1'
        )

        masked = parse.mask(original)

        for value in (
            "Guest WiFi", "alice", "secret", "abc", "guest_account", "aa:bb",
            "AAA_test_AP_portal_test", "json_user", "192.0.2.3", "2001:db8::1",
        ):
            self.assertNotIn(value, masked)

    def test_slash_separated_nginx_timestamp_is_parsed(self):
        parsed = parse.parse_line(
            "2026/09/03 23:51:49 [emerg] 123#0: bind() failed",
            date(2026, 9, 4),
        )

        self.assertEqual(parsed[0].isoformat(sep=" "), "2026-09-03 23:51:49")

    def test_timezone_before_year_is_not_mistaken_for_yearless_time(self):
        parsed = parse.parse_line("Thu Jan 1 00:00:16 UTC 1970 daemon: boot", date(2026, 9, 7))

        self.assertEqual(parsed[0].isoformat(sep=" "), "1970-01-01 00:00:16")

    def test_time_of_day_without_date_is_classified_as_unparsed(self):
        self.assertEqual(
            parse._format_signature(". 03:39"),
            "time-of-day only (no calendar date)",
        )

    def test_nested_tar_skips_protected_payloads(self):
        nested = tar_bytes([
            ("messages", b"Sep 01 10:00:00 host: safe event\n"),
            ("etc/awrt/private", b"must not be read"),
        ])
        outer = tar_bytes([("etc/log/embedded.tar.gz", gzip.compress(nested))], mode="w:gz")

        with tempfile.TemporaryDirectory() as directory:
            archive_path = os.path.join(directory, "LOGS-TEST.tar.gz")
            with open(archive_path, "wb") as stream:
                stream.write(outer)
            skipped = []

            found = list(parse.iter_members(archive_path, skipped))

        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][1], b"Sep 01 10:00:00 host: safe event\n")
        self.assertTrue(any("protected path" in row["reason"] for row in skipped))

    def test_corrupt_included_gzip_is_skipped_with_warning(self):
        skipped = []
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            found = list(parse._extract_nested(
                "etc/log/messages.gz",
                b"\x1f\x8bcorrupt",
                "A8",
                skipped,
            ))

        self.assertEqual(found, [])
        self.assertIn("WARNING: skipping unreadable archive member", stderr.getvalue())
        self.assertTrue(any(row["reason"].startswith("corrupt or unreadable") for row in skipped))

    def test_cross_file_duplicates_are_removed_but_same_file_repeats_remain(self):
        line = b"Sep 01 10:00:00 host: repeated event\n"
        archive = tar_bytes([
            ("CONFIGS-TEST-2026-09-01.tar.gz", b""),
            ("etc/log/messages", line + line + b"Thu Jan 1 00:00:16 UTC 1970 kernel: clock not set\n"),
            ("etc/log/syslog", line),
        ], mode="w:gz")

        with tempfile.TemporaryDirectory() as directory:
            old_cwd = os.getcwd()
            try:
                os.chdir(directory)
                os.mkdir("logs")
                with open("logs/LOGS-TEST.tar.gz", "wb") as stream:
                    stream.write(archive)
                with patch.object(config, "LOG_DIR", "logs"), patch.object(config, "OUT_DIR", "out"):
                    parse.main()

                with open("out/events.csv", newline="", encoding="utf-8") as stream:
                    events = list(csv.DictReader(stream))
                with open("out/parse_summary.csv", newline="", encoding="utf-8") as stream:
                    summary = next(csv.DictReader(stream))
            finally:
                os.chdir(old_cwd)

        self.assertEqual(len(events), 3)
        self.assertEqual([row["clock_suspect"] for row in events], ["0", "0", "1"])
        self.assertEqual(summary["source_lines"], "4")
        self.assertEqual(summary["duplicate_lines_removed"], "1")
        self.assertEqual(summary["clock_suspect_events_over_365d_from_config_date"], "1")
        self.assertEqual(summary["first_time"], "2026-09-01 10:00:00")


if __name__ == "__main__":
    unittest.main()
