import unittest
from tempfile import NamedTemporaryFile
from unittest.mock import patch

from nmap2json import nmap_xml_to_json
from nmap2json.smarthash import (
    HEADERS_TOCLEAN,
    HASH_EXCLUSIONS_ENV,
    SMART_HASH_SCRIPTS,
    anonymise_cookies,
    anonymise_headers,
    _load_hash_exclusion_headers,
    master_clean,
    no_time,
)


class SmartHashTests(unittest.TestCase):
    def test_request_ids_do_not_change_script_port_or_host_hash(self):
        def hashes(script_id, output):
            if script_id == "masscan-detection":
                scanner = "masscan"
                detail = f'<service name="http" banner="{output}"/>'
            else:
                scanner = "nmap"
                detail = f'<script id="{script_id}" output="{output}"/>'
            xml = (
                f'<nmaprun scanner="{scanner}"><host><address addr="192.0.2.1"/>'
                '<ports><port protocol="tcp" portid="80"><state state="open"/>'
                f"{detail}</port></ports></host></nmaprun>"
            )
            host = nmap_xml_to_json(xml)[0]
            port = host["ports"][0]
            script = port["scripts"][0]
            self.assertEqual(script["id"], script_id)
            return script["hsh256"], port["hsh256"], host["hsh256"]

        output = (
            "  rndr-id: adc6bc65-7e36-4bba&#10;"
            "  Server: cloudflare&#10;"
            "  CF-RAY: a6cff2971ec51c73-FRA&#10;"
            "  alt-svc: h3"
        )
        for script in (*SMART_HASH_SCRIPTS, "banner", "masscan-detection"):
            with self.subTest(script=script):
                original = hashes(script, output)
                for changed in (
                    output.replace("adc6bc65-7e36-4bba", "01234567-89ab-cdef"),
                    output.replace("a6cff2971ec51c73-FRA", "9879e72e7d656f6f-CDG"),
                ):
                    self.assertEqual(original, hashes(script, changed))
                for changed in (
                    output.replace("cloudflare", "other-edge"),
                    output.replace("h3", "h2"),
                    output.replace("4bba", "4bb"),
                ):
                    for before, after in zip(original, hashes(script, changed)):
                        self.assertNotEqual(before, after)

    def test_banner_masks_only_request_id_values_and_preserves_input(self):
        for script in ("banner", "masscan-detection"):
            for sep in ("\r\n", "\n", r"\0d\0a", r"\x0D\x0A", r"\r\n"):
                with self.subTest(script=script, sep=sep):
                    output = sep.join(
                        [
                            "HTTP/1.1 200 OK",
                            "Cf-Ray: abc",
                            "RNDR-ID: defg",
                            "Server: cdn",
                        ]
                    )
                    item = {"id": script, "output": output}
                    report = {"ports": [{"scripts": [item]}]}
                    cleaned = master_clean(report, SMART_HASH_SCRIPTS)
                    self.assertEqual(
                        cleaned["ports"][0]["scripts"][0]["output"],
                        output.replace("abc", "XXX").replace("defg", "XXXX"),
                    )
                    self.assertEqual(item["output"], output)

    def test_issue_5_masks_moving_http_header_parts(self):
        output = "\n".join(
            [
                "Date: Wed, 01 Oct 2025 06:28:59 GMT",
                "CF-Ray: 9879e72e7d656f6f-CDG",
                'ETag: "e3b0b55949321bee09e380eb849f90fd"',
                "Set-Cookie: comexio_session_id=ucbloft6ln6d271udthjugg3g2; "
                "expires=Fri, 10-Oct-2025 14:29:07 GMT; path=/",
            ]
        )

        cleaned = anonymise_headers(
            anonymise_cookies(no_time(output)),
            HEADERS_TOCLEAN,
        )

        self.assertNotIn("Wed, 01 Oct 2025 06:28:59 GMT", cleaned)
        self.assertNotIn("9879e72e7d656f6f-CDG", cleaned)
        self.assertNotIn("e3b0b55949321bee09e380eb849f90fd", cleaned)
        self.assertNotIn("ucbloft6ln6d271udthjugg3g2", cleaned)
        self.assertIn("CF-Ray: XXXXXXXXXXXXXXXXXXXX", cleaned)
        self.assertIn("ETag: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", cleaned)
        self.assertIn("comexio_session_id=[REDACTED]", cleaned)

    def test_special_header_does_not_stop_later_header_cleanup(self):
        output = "\n".join(
            [
                'content-security-policy-report-only: script-src nonce-"abc123"',
                "ETag: changing-value",
            ]
        )

        cleaned = anonymise_headers(output, HEADERS_TOCLEAN)

        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("changing-value", cleaned)
        self.assertIn("ETag: XXXXXXXXXXXXXX", cleaned)

    def test_issue_7_masks_github_and_fastly_request_headers(self):
        output = "\n".join(
            [
                "X-GitHub-Request-Id: C561:71A05:1027E40:10585CC:69218E59",
                "X-Fastly-Request-ID: f1271990bf630f317be33e46e46b83674e173c56",
            ]
        )

        cleaned = anonymise_headers(output, HEADERS_TOCLEAN)

        self.assertNotIn("C561:71A05:1027E40:10585CC:69218E59", cleaned)
        self.assertNotIn("f1271990bf630f317be33e46e46b83674e173c56", cleaned)
        self.assertIn(
            "X-GitHub-Request-Id: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", cleaned
        )
        self.assertIn(
            "X-Fastly-Request-ID: XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", cleaned
        )

    def test_issue_8_masks_connection_id_header(self):
        output = "\n".join(
            [
                "Server: ngs-media-server",
                "Connection-Id: 6cR9g0UtgXF2T9ck",
            ]
        )

        cleaned = anonymise_headers(output, HEADERS_TOCLEAN)

        self.assertNotIn("6cR9g0UtgXF2T9ck", cleaned)
        self.assertIn("Connection-Id: XXXXXXXXXXXXXXXX", cleaned)

    def test_hash_exclusion_headers_can_load_from_config_file(self):
        with NamedTemporaryFile("w", encoding="utf-8") as config:
            config.write('{"http_headers_to_mask": ["x-custom-id"]}')
            config.flush()

            with patch.dict("os.environ", {HASH_EXCLUSIONS_ENV: config.name}):
                self.assertEqual(_load_hash_exclusion_headers(), ["x-custom-id"])


if __name__ == "__main__":
    unittest.main()
