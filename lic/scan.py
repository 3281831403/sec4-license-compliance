"""License compliance scanning for dependency trees.

The scanner reads a manifest, walks the full dependency tree (including every
transitive dependency), and compares every declared license against a policy
that lists allowed licenses and individually justified exemptions.
"""

from __future__ import annotations

from fnmatch import fnmatch
from typing import Any, Iterable, Mapping


def _text(value: Any) -> str:
    """Return a trimmed string for any scalar value."""
    if value is None:
        return ""
    return str(value).strip()


def _key(value: Any) -> str:
    """Return the comparison key used for license identifiers."""
    return _text(value).lower()


def _license_ids(component: Any) -> tuple[str, ...]:
    """Collect the license identifiers declared by one component."""
    if not isinstance(component, Mapping):
        return ()
    entries: list[Any] = []
    single = component.get("license")
    if single is not None:
        entries.append(single)
    many = component.get("licenses")
    if many is not None:
        entries.append(many)
    ids: list[str] = []
    for entry in entries:
        values = entry if isinstance(entry, (list, tuple, set)) else (entry,)
        for value in values:
            licence = _text(value)
            if licence and licence not in ids:
                ids.append(licence)
    return tuple(ids)


def _child_entries(component: Any) -> tuple[Any, ...]:
    """Return the raw child entries stored on a manifest or component."""
    if not isinstance(component, Mapping):
        return ()
    children = component.get("dependencies")
    if children is None:
        return ()
    if isinstance(children, Mapping):
        return tuple(children.values())
    return tuple(children)


def _record(entry: Any) -> dict:
    """Build one dependency record, recursively keeping nested dependencies."""
    if not isinstance(entry, Mapping):
        raise TypeError("dependency entry must be a mapping")
    name = _text(entry.get("name"))
    if not name:
        raise ValueError("dependency entry is missing a name")
    return {
        "name": name,
        "version": _text(entry.get("version")),
        "licenses": _license_ids(entry),
        "dependencies": tuple(_record(child) for child in _child_entries(entry)),
    }


def _walk(records: Any) -> Iterable[dict]:
    """Yield every parsed component in depth-first order."""
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        yield record
        yield from _walk(record.get("dependencies", ()))


def _exemption_rule(component: Any, lic: Any, policy: Any) -> dict | None:
    """Return the justified, concrete exemption rule covering the license."""
    name = (
        _text(component.get("name"))
        if isinstance(component, Mapping)
        else _text(component)
    )
    target = _key(lic)
    if not target or not name:
        return None
    for rule in (policy or {}).get("exemptions", ()) or ():
        if not isinstance(rule, Mapping):
            continue
        # An exemption is only valid when it carries a recorded basis.
        if not _text(rule.get("basis")):
            continue
        rule_licence = _text(rule.get("license"))
        rule_component = _text(rule.get("component"))
        # Wildcard or empty rules are not exemptions: both fields must name a
        # concrete license and a concrete component.
        if (
            not rule_licence
            or rule_licence == "*"
            or not rule_component
            or rule_component == "*"
        ):
            continue
        if fnmatch(target, _key(rule_licence)) and fnmatch(
            name.lower(), rule_component.lower()
        ):
            return rule
    return None


def parse_manifest(manifest: Any) -> dict:
    """Parse a manifest into a project description with dependency records."""
    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be a mapping")
    project = _text(manifest.get("project")) or "project"
    return {
        "project": project,
        "licenses": _license_ids(manifest),
        "dependencies": tuple(_record(entry) for entry in _child_entries(manifest)),
    }


def expand(deps: Any) -> set[str]:
    """Return every dependency name reachable in the given tree."""
    names: set[str] = set()
    stack = list(deps or ())
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            name = _text(node)
            if name:
                names.add(name)
            continue
        if not isinstance(node, Mapping):
            continue
        name = _text(node.get("name"))
        if not name:
            continue
        names.add(name)
        stack.extend(_child_entries(node))
    return names


def check_license(lic: Any, policy: Any) -> bool:
    """Return True when the license is accepted by the policy whitelist."""
    target = _key(lic)
    if not target:
        return False
    allow = {
        _key(entry)
        for entry in (policy or {}).get("allow", ()) or ()
        if _key(entry)
    }
    # An empty whitelist accepts nothing; the policy itself is reported as
    # invalid by validate_policy rather than silently permitting everything.
    if not allow:
        return False
    return target in allow


def check_multi(lics: Any, policy: Any) -> bool:
    """Return True only when every declared license is accepted."""
    if isinstance(lics, str) or not isinstance(lics, Iterable):
        values = (lics,)
    else:
        values = tuple(lics)
    licenses = [value for value in (_text(item) for item in values) if value]
    if not licenses:
        return False
    return all(check_license(licence, policy) for licence in licenses)


def check_missing(component: Any) -> bool:
    """Return True when the component's license declaration is usable."""
    return bool(_license_ids(component))


def check_exemption(component: Any, policy: Any) -> bool:
    """Return True when the component holds a justified, concrete exemption."""
    return any(
        _exemption_rule(component, licence, policy) is not None
        for licence in _license_ids(component)
    )


def validate_policy(policy: Any) -> list[str]:
    """Return the problems found in a policy definition."""
    issues: list[str] = []
    if not isinstance(policy, Mapping):
        return ["policy is not a mapping"]
    allow = {_key(entry) for entry in policy.get("allow", ()) or () if _key(entry)}
    if not allow:
        issues.append("empty whitelist: an allow list must name concrete license ids")
    elif "*" in allow:
        issues.append("wildcard whitelist entry: a whitelist needs concrete license ids")
    rules = list(policy.get("exemptions", ()) or ())
    if not rules:
        issues.append("missing exemption rules: exemptions must be justified one by one")
    for rule in rules:
        if not isinstance(rule, Mapping):
            issues.append("invalid exemption rule: entry is not a mapping")
            continue
        licence = _text(rule.get("license"))
        component = _text(rule.get("component"))
        if licence in ("", "*") or component in ("", "*"):
            issues.append("wildcard exemption: an exemption must name a license and a component")
        if not _text(rule.get("basis")):
            issues.append(
                "exemption without basis: "
                f"{licence or component or 'unnamed rule'}"
            )
    return issues


def _scan_one(parsed: dict, policy: Any) -> dict:
    """Scan one parsed project against the policy."""
    issues = validate_policy(policy)
    violations: list[dict] = []
    exemptions: list[dict] = []
    checked: list[str] = []

    for component in _walk(parsed.get("dependencies", ())):
        name = _text(component.get("name"))
        checked.append(name)
        if not check_missing(component):
            violations.append(
                {
                    "component": name,
                    "version": _text(component.get("version")),
                    "license": "",
                    "reason": "missing license",
                }
            )
            continue
        licenses = tuple(component.get("licenses", ()))
        if check_multi(licenses, policy):
            continue
        for licence in licenses:
            if check_license(licence, policy):
                continue
            rule = _exemption_rule(component, licence, policy)
            if rule is not None:
                exemptions.append(
                    {
                        "component": name,
                        "license": licence,
                        "basis": _text(rule.get("basis")),
                    }
                )
                continue
            violations.append(
                {
                    "component": name,
                    "version": _text(component.get("version")),
                    "license": licence,
                    "reason": "license not allowed",
                }
            )

    return {
        "project": parsed.get("project", "project"),
        "compliant": not violations and not issues,
        "checked": checked,
        "violations": violations,
        "exemptions": exemptions,
        "policy_issues": issues,
    }


def scan_batch(projects: Any, policy: Any) -> dict:
    """Scan several projects independently, keyed by project name."""
    results: dict[str, dict] = {}
    for entry in projects or ():
        parsed = parse_manifest(entry)
        results[parsed["project"]] = _scan_one(parsed, policy)
    return results
