"""Behavioural tests for the node_red_version_scan module.

These tests load the shipped module definition and exercise its version
detection regex the way the HTTP engine does (``re.findall`` on the response
body, then joined into the log line). They cover a real Node-RED settings
response, the same document pretty-printed, and JSON from other applications
that happens to carry a ``version`` key.
"""

import re
from pathlib import Path

import pytest
import yaml

MODULE_PATH = (
    Path(__file__).resolve().parents[2] / "nettacker" / "modules" / "scan" / "node_red_version.yaml"
)


@pytest.fixture(scope="module")
def module():
    with open(MODULE_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


@pytest.fixture(scope="module")
def step(module):
    return module["payloads"][0]["steps"][0]


@pytest.fixture(scope="module")
def content_regex(step):
    return re.compile(step["response"]["conditions"]["content"]["regex"])


def extract_version(content_regex, body):
    """Reproduce how the engine turns the content condition into a log value.

    ``http.response_conditions_matched`` runs ``re.findall`` over the body and
    joins the de-duplicated matches for the log line, so a single capture group
    logs just the captured version string.
    """
    matches = re.findall(content_regex, body)
    return " ".join(sorted(set(matches)))


# ---------------------------------------------------------------------------
# Module metadata / structure
# ---------------------------------------------------------------------------


def test_module_metadata(module):
    info = module["info"]
    assert info["name"] == "node_red_version_scan"
    # Must live in the `node_red` profile so `-p node_red` runs it with the rest.
    assert "node_red" in info["profiles"]
    assert "scan" in info["profiles"]


def test_targets_settings_endpoint_on_expected_ports(step):
    fuzzer = step["url"]["nettacker_fuzzer"]
    assert fuzzer["input_format"].endswith("/settings")
    data = fuzzer["data"]
    assert data["schema"] == ["http", "https"]
    # Node-RED's default port (1880) plus the common web ports.
    assert set(data["ports"]) == {80, 443, 1880}


def test_requires_http_200(step):
    conditions = step["response"]["conditions"]
    assert conditions["status_code"]["regex"] == "200"
    assert step["response"]["condition_type"] == "and"
    assert step["response"]["log"] == "response_dependent['content']"


# ---------------------------------------------------------------------------
# Detection: the version is captured for the documented response shapes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, expected",
    [
        # Trimmed real response from nodered/node-red 5.0.12.
        (
            '{"httpNodeRoot":"/","version":"5.0.12","context":{"default":"memory",'
            '"stores":["memory"]},"codeEditor":{"lib":"monaco","options":{}}}',
            "5.0.12",
        ),
        # Older 3.x/4.x shape: other keys between httpNodeRoot and version.
        (
            '{"httpNodeRoot":"/","context":{"default":"memory"},"version":"3.1.0",'
            '"flowFilePretty":true}',
            "3.1.0",
        ),
        # Reverse-proxied under a subpath.
        ('{"httpNodeRoot":"/red/","version":"4.0.9"}', "4.0.9"),
        # Pre-release suffix.
        ('{"httpNodeRoot":"/","version":"5.1.0-beta.2"}', "5.1.0-beta.2"),
        # Pretty-printed JSON.
        ('{\n  "httpNodeRoot": "/",\n  "version": "2.2.3"\n}', "2.2.3"),
    ],
)
def test_logs_only_the_version_string(content_regex, body, expected):
    assert extract_version(content_regex, body) == expected


# ---------------------------------------------------------------------------
# False positives: nothing is captured for unrelated responses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        # Unrelated JSON with a version key but no Node-RED settings shape.
        '{"version":"1.2.3","status":"ok"}',
        # httpNodeRoot present but no version at all.
        '{"httpNodeRoot":"/","context":{"default":"memory"}}',
        # Version appears before httpNodeRoot (not Node-RED's shape).
        '{"version":"1.2.3","httpNodeRoot":"/"}',
        # Non-semver version value.
        '{"httpNodeRoot":"/","version":"dev"}',
        # Login page / HTML.
        "<html><title>Node-RED</title></html>",
        # Empty body.
        "",
    ],
)
def test_no_false_positive_match(content_regex, body):
    assert re.findall(content_regex, body) == []
