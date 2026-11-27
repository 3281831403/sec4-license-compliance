"""Public tests for the license compliance scanner."""

from __future__ import annotations

from lic.scan import check_license, expand, parse_manifest, scan_batch

MANIFEST = {
    "project": "storefront",
    "licenses": ["MIT"],
    "dependencies": [
        {
            "name": "web",
            "version": "1.0.0",
            "license": "MIT",
            "dependencies": [
                {
                    "name": "router",
                    "version": "0.4.0",
                    "license": "Apache-2.0",
                },
                {
                    "name": "chart",
                    "version": "2.1.0",
                    "licenses": ["MIT", "GPL-3.0-only"],
                    "dependencies": [
                        {
                            "name": "left-pad",
                            "version": "1.3.0",
                            "license": "GPL-3.0-only",
                            "dependencies": [],
                        }
                    ],
                },
            ],
        }
    ],
}


def _policy(allow: list[str]) -> dict:
    return {
        "allow": list(allow),
        "exemptions": [
            {
                "license": "GPL-3.0-only",
                "component": "legacy-tool",
                "basis": "legal review 2024-17",
            }
        ],
    }


def test_parse_manifest_keeps_nested_dependencies() -> None:
    parsed = parse_manifest(MANIFEST)

    assert parsed["project"] == "storefront"
    assert parsed["licenses"] == ("MIT",)
    assert [entry["name"] for entry in parsed["dependencies"]] == ["web"]

    web = parsed["dependencies"][0]
    children = web.get("dependencies", ())
    assert [entry["name"] for entry in children] == ["router", "chart"]

    chart = children[1]
    assert chart["licenses"] == ("MIT", "GPL-3.0-only")
    grandchildren = chart.get("dependencies", ())
    assert [entry["name"] for entry in grandchildren] == ["left-pad"]


def test_expand_walks_every_dependency_level() -> None:
    parsed = parse_manifest(MANIFEST)

    assert expand(parsed["dependencies"]) == {
        "web",
        "router",
        "chart",
        "left-pad",
    }
    assert expand(parsed["dependencies"][0].get("dependencies", ())) == {
        "router",
        "chart",
        "left-pad",
    }


def test_check_license_follows_the_policy_whitelist() -> None:
    policy = _policy(["MIT", "Apache-2.0"])

    assert check_license("MIT", policy) is True
    assert check_license("Apache-2.0", policy) is True
    assert check_license("GPL-3.0-only", policy) is False
    assert check_license("BSD-3-Clause", policy) is False


def test_scan_reports_components_without_a_license() -> None:
    manifest = {
        "project": "reporting",
        "licenses": ["MIT"],
        "dependencies": [
            {"name": "ghost", "version": "0.1.0", "dependencies": []},
        ],
    }

    report = scan_batch([manifest], _policy(["MIT"]))["reporting"]

    assert report["compliant"] is False
    assert [
        (violation["component"], violation["license"], violation["reason"])
        for violation in report["violations"]
    ] == [("ghost", "", "missing license")]


def test_scan_batch_keeps_projects_independent() -> None:
    clean = {
        "project": "clean",
        "licenses": ["MIT"],
        "dependencies": [
            {"name": "web", "version": "1.0.0", "license": "MIT", "dependencies": []},
        ],
    }
    dirty = {
        "project": "dirty",
        "licenses": ["MIT"],
        "dependencies": [
            {
                "name": "cache",
                "version": "3.0.0",
                "license": "GPL-3.0-only",
                "dependencies": [],
            },
        ],
    }

    reports = scan_batch([clean, dirty], _policy(["MIT"]))

    assert reports["clean"]["compliant"] is True
    assert reports["clean"]["violations"] == []
    assert reports["dirty"]["compliant"] is False
    assert [
        violation["component"] for violation in reports["dirty"]["violations"]
    ] == ["cache"]