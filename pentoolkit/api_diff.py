"""Offline comparison of two saved, sanitized API contract inventories."""
from __future__ import annotations

import re


MAX_CHANGES = 5_000
SENSITIVE_FIELDS = {
    "admin", "isadmin", "isstaff", "issuperuser", "superuser", "role", "roles",
    "group", "groups", "permissions", "ownerid", "userid", "tenantid", "accountid",
    "email", "phone", "address", "ssn", "socialsecuritynumber", "password", "token",
    "accesstoken", "refreshtoken", "apikey", "secret", "credential", "creditcard",
    "dob", "dateofbirth",
}
IDENTIFIER_PARAMETER = re.compile(
    r"(?:^|[_-])(?:id|user_?id|tenant_?id|account_?id|order_?id|object_?id|resource_?id)$", re.I)
_CATEGORY_ORDER = {
    "Security review": 0,
    "Scope review": 1,
    "Schema review": 2,
    "Potentially breaking": 3,
    "Security tightened": 4,
    "Added route": 5,
    "Removed route": 6,
    "Contract change": 7,
    "Documentation change": 8,
}


def _label(value, limit: int = 500) -> str:
    return " ".join(str(value or "").split())[:limit]


def _route(operation: dict) -> str:
    return f"{_label(operation.get('method', '?'), 20).upper()} {_label(operation.get('path', '/'), 1200)}"


def _auth(operation: dict) -> str:
    schemes = ", ".join(_label(value, 100) for value in operation.get("auth_schemes", []))
    scopes = ", ".join(_label(value, 100) for value in operation.get("auth_scopes", []))
    state = _label(operation.get("auth", "Not declared"), 80)
    details = "; ".join(value for value in (schemes, f"scopes: {scopes}" if scopes else "") if value)
    return f"{state} ({details})" if details else state


def _operation_map(spec: dict) -> dict[tuple[str, str], dict]:
    result = {}
    for operation in spec.get("operations", []):
        method = _label(operation.get("method", ""), 20).upper()
        path = _label(operation.get("path", ""), 1200)
        if method and path:
            result[(method, path)] = operation
    return result


def _item_map(items: list[dict], *, location: bool = False,
              response_code: bool = False) -> dict[tuple[str, ...], dict]:
    result = {}
    for item in items:
        name = _label(item.get("name", ""), 160)
        if not name:
            continue
        key = (name,)
        if location:
            key = (_label(item.get("in", "unknown"), 30).casefold(), name)
        elif response_code:
            key = (_label(item.get("code", ""), 30), name)
        result[key] = item
    return result


def _field_value(item: dict) -> str:
    return f"type {item.get('type') or 'unknown'}; {'required' if item.get('required') else 'optional'}"


def _sensitive(name: str) -> bool:
    normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name.split(".")[-1])
    return normalized.casefold().replace("_", "") in SENSITIVE_FIELDS


def compare_specs(baseline: dict, current: dict) -> dict:
    """Return a bounded, sanitized change list; this function performs no I/O."""
    before_ops = _operation_map(baseline)
    after_ops = _operation_map(current)
    changes = []
    truncated = False
    baseline_inventory = int(baseline.get("inventory_version", 1) or 1)
    current_inventory = int(current.get("inventory_version", 1) or 1)
    detailed_inventory_available = baseline_inventory >= 2 and current_inventory >= 2

    def add(category: str, kind: str, route: str, summary: str,
            before: str = "", after: str = "") -> None:
        nonlocal truncated
        if len(changes) >= MAX_CHANGES:
            truncated = True
            return
        changes.append({
            "category": category,
            "kind": kind,
            "route": _label(route, 1300),
            "summary": _label(summary, 500),
            "before": _label(before, 700),
            "after": _label(after, 700),
        })

    for attribute, label in (("title", "API title"), ("version", "API version"),
                             ("format", "description format")):
        old_value = _label(baseline.get(attribute, ""), 200)
        new_value = _label(current.get(attribute, ""), 200)
        if old_value != new_value:
            add("Documentation change", f"{attribute}_changed", "API contract",
                f"{label} changed.", old_value or "Not set", new_value or "Not set")
    if not detailed_inventory_available:
        add("Schema review", "inventory_version_mismatch", "API contract",
            "One or both saved imports use an older inventory format. Parameter, content-type, authorization-scope, and response-schema comparisons may be incomplete; reimport both source files for a fuller diff.",
            f"Inventory v{baseline_inventory}", f"Inventory v{current_inventory}")

    old_schemes = {item.get("name", ""): item for item in baseline.get("security_schemes", [])}
    new_schemes = {item.get("name", ""): item for item in current.get("security_schemes", [])}
    for name in sorted(new_schemes.keys() - old_schemes.keys()):
        scheme = new_schemes[name]
        add("Security review", "security_scheme_added", "API security",
            f"Security scheme {name} was added to the contract.", "Absent",
            _scheme_value(scheme))
    for name in sorted(old_schemes.keys() - new_schemes.keys()):
        scheme = old_schemes[name]
        add("Security review", "security_scheme_removed", "API security",
            f"Security scheme {name} was removed from the contract.",
            _scheme_value(scheme), "Absent")
    for name in sorted(old_schemes.keys() & new_schemes.keys()):
        before_value = _scheme_value(old_schemes[name], include_extended=detailed_inventory_available)
        after_value = _scheme_value(new_schemes[name], include_extended=detailed_inventory_available)
        if before_value != after_value:
            add("Security review", "security_scheme_changed", "API security",
                f"Security scheme {name} configuration changed; confirm equivalent protection.",
                before_value, after_value)

    scope_limited = any(
        spec.get("truncated") or spec.get("out_of_scope_operations")
        for spec in (baseline, current)
    )
    for key in sorted(after_ops.keys() - before_ops.keys()):
        operation = after_ops[key]
        method_route = _route(operation)
        operation_scope = str(operation.get("scope_status", ""))
        if scope_limited:
            add("Scope review", "route_scope_uncertain", method_route,
                "Route is retained in only one snapshot; the other contract omitted out-of-scope or capped routes.",
                "Not retained", _auth(operation))
        elif "Uncertain" in operation_scope or "Mixed" in operation_scope:
            add("Scope review", "route_scope_uncertain", method_route,
                "Route is present in only one snapshot and has mixed or uncertain server scope; confirm scope before interpreting it.",
                "Not retained", _auth(operation))
        elif key[0] in {"POST", "PUT", "PATCH", "DELETE"} and operation.get("auth") != "Required":
            add("Security review", "route_added", method_route,
                "New state-changing route does not declare required authentication; confirm intended access.",
                "Absent", _auth(operation))
        else:
            add("Added route", "route_added", method_route,
                "Route added to the newer contract.", "Absent", _auth(operation))

    for key in sorted(before_ops.keys() - after_ops.keys()):
        operation = before_ops[key]
        operation_scope = str(operation.get("scope_status", ""))
        if scope_limited:
            add("Scope review", "route_scope_uncertain", _route(operation),
                "Route is retained in only one snapshot; the other contract omitted out-of-scope or capped routes.",
                _auth(operation), "Not retained")
        elif "Uncertain" in operation_scope or "Mixed" in operation_scope:
            add("Scope review", "route_scope_uncertain", _route(operation),
                "Route is present in only one snapshot and has mixed or uncertain server scope; confirm scope before interpreting it.",
                _auth(operation), "Not retained")
        else:
            add("Potentially breaking", "route_removed", _route(operation),
                "Route was present in the baseline and is absent from the newer contract.",
                _auth(operation), "Absent")

    for key in sorted(before_ops.keys() & after_ops.keys()):
        old = before_ops[key]
        new = after_ops[key]
        route = _route(new)
        old_auth = _label(old.get("auth", "Not declared"), 80)
        new_auth = _label(new.get("auth", "Not declared"), 80)
        if old_auth != new_auth:
            if old_auth == "Required" and new_auth != "Required":
                category = "Security review"
                summary = f"Declared authentication changed from {old_auth} to {new_auth}."
            elif new_auth == "Required" and old_auth != "Required":
                category = "Security tightened"
                summary = f"Declared authentication changed from {old_auth} to {new_auth}; check client impact."
            else:
                category = "Security review"
                summary = f"Declared authentication changed from {old_auth} to {new_auth}; confirm intended access."
            add(category, "auth_changed", route, summary, _auth(old), _auth(new))
        elif set(old.get("auth_schemes", [])) != set(new.get("auth_schemes", [])):
            add("Security review", "auth_schemes_changed", route,
                "Authentication scheme declarations changed; confirm equivalent protection.",
                ", ".join(old.get("auth_schemes", [])) or "None listed",
                ", ".join(new.get("auth_schemes", [])) or "None listed")
        old_scopes = set(old.get("auth_scopes", []))
        new_scopes = set(new.get("auth_scopes", []))
        if detailed_inventory_available and old_scopes != new_scopes:
            add("Security review", "auth_scopes_changed", route,
                "Declared authorization scopes changed; verify access levels and client impact.",
                ", ".join(sorted(old_scopes)) or "None listed",
                ", ".join(sorted(new_scopes)) or "None listed")

        old_servers = set(old.get("servers", []))
        new_servers = set(new.get("servers", []))
        old_scope = old.get("scope_status", "")
        new_scope = new.get("scope_status", "")
        if old_scope != new_scope and (
                "Uncertain" in str(old_scope) or "Uncertain" in str(new_scope)
                or "Mixed" in str(old_scope) or "Mixed" in str(new_scope)):
            add("Scope review", "scope_status_changed", route,
                "The documented server scope became mixed or uncertain; confirm it before any testing.",
                old_scope, new_scope)
        if old_servers != new_servers:
            add("Contract change", "servers_changed", route,
                "Documented server list changed; review the affected deployment scope.",
                ", ".join(sorted(old_servers)) or "Project target (implicit)",
                ", ".join(sorted(new_servers)) or "Project target (implicit)")

        if detailed_inventory_available:
            old_types = set(old.get("request_content_types", []))
            new_types = set(new.get("request_content_types", []))
            for media_type in sorted(new_types - old_types):
                add("Contract change", "request_media_added", route,
                    f"Accepted request content type {media_type} added.", "Absent", media_type)
            for media_type in sorted(old_types - new_types):
                add("Potentially breaking", "request_media_removed", route,
                    f"Accepted request content type {media_type} removed.", media_type, "Absent")

        schema_incomplete = old.get("schema_refs_incomplete") or new.get("schema_refs_incomplete")
        if detailed_inventory_available and schema_incomplete:
            add("Schema review", "external_refs_present", route,
                "Request/response schemas may be incomplete because references were external or exceeded the inspection limit.",
                "See saved specs", "See saved specs")
        elif detailed_inventory_available:
            _compare_items(add, route, "parameter", old.get("parameters", []),
                           new.get("parameters", []), location=True)
            _compare_items(add, route, "request_field", old.get("request_fields", []),
                           new.get("request_fields", []), request=True)
            _compare_items(add, route, "response_field", old.get("response_fields", []),
                           new.get("response_fields", []), response=True)
            _compare_response_types(add, route, old.get("response_types", []),
                                    new.get("response_types", []))

        if detailed_inventory_available:
            old_codes = set(old.get("response_codes", []))
            new_codes = set(new.get("response_codes", []))
            for code in sorted(new_codes - old_codes):
                add("Contract change", "response_added", route,
                    f"Response code {code} added to the contract.", "Absent", code)
            for code in sorted(old_codes - new_codes):
                add("Potentially breaking", "response_removed", route,
                    f"Response code {code} removed from the contract.", code, "Absent")

        for attribute, label in (("operation_id", "operation ID"), ("summary", "summary"),
                                 ("tags", "tags")):
            old_value = old.get(attribute, "")
            new_value = new.get(attribute, "")
            old_value = ", ".join(old_value) if isinstance(old_value, list) else str(old_value or "")
            new_value = ", ".join(new_value) if isinstance(new_value, list) else str(new_value or "")
            if old_value != new_value:
                add("Documentation change", f"{attribute}_changed", route,
                    f"Documented {label} changed.", old_value or "Not set", new_value or "Not set")

    changes.sort(key=lambda item: (
        _CATEGORY_ORDER.get(item["category"], 99), item["route"], item["kind"], item["summary"]
    ))
    summary = {
        "change_count": len(changes),
        "security_reviews": sum(item["category"] == "Security review" for item in changes),
        "potentially_breaking": sum(item["category"] == "Potentially breaking" for item in changes),
        "security_tightened": sum(item["category"] == "Security tightened" for item in changes),
        "scope_reviews": sum(item["category"] == "Scope review" for item in changes),
        "schema_reviews": sum(item["category"] == "Schema review" for item in changes),
        "routes_added": sum(item["kind"] == "route_added" for item in changes),
        "routes_removed": sum(item["kind"] == "route_removed" for item in changes),
    }
    return {
        "summary": summary,
        "changes": changes,
        "truncated": truncated,
        "scope_limited": scope_limited,
        "detailed_inventory_available": detailed_inventory_available,
        "baseline": _spec_label(baseline),
        "current": _spec_label(current),
    }


def _spec_label(spec: dict) -> dict:
    return {
        "id": _label(spec.get("id", ""), 40),
        "title": _label(spec.get("title", "API contract"), 200),
        "version": _label(spec.get("version", ""), 100),
        "file": _label(spec.get("file", ""), 180),
        "sha256": _label(spec.get("sha256", ""), 64),
        "inventory_version": int(spec.get("inventory_version", 1) or 1),
        "out_of_scope_operations": int(spec.get("out_of_scope_operations", 0) or 0),
        "uncertain_operations": int(spec.get("uncertain_operations", 0) or 0),
        "truncated": bool(spec.get("truncated")),
        "schema_refs_incomplete": any(
            operation.get("schema_refs_incomplete") for operation in spec.get("operations", [])),
    }


def _scheme_value(scheme: dict, *, include_extended: bool = True) -> str:
    pieces = [scheme.get("type", ""), scheme.get("scheme", ""), scheme.get("in", "")]
    if include_extended:
        pieces.extend(scheme.get("flows", []))
        pieces.extend(f"scope:{value}" for value in scheme.get("scopes", []))
        if scheme.get("bearer_format"):
            pieces.append(f"bearer:{scheme['bearer_format']}")
    return "; ".join(_label(value, 100) for value in pieces if value) or "Configuration omitted"


def _compare_response_types(add, route: str, before: list[dict], after: list[dict]) -> None:
    old_types = {(item.get("code", ""), item.get("media_type", "")): item.get("type", "")
                 for item in before}
    new_types = {(item.get("code", ""), item.get("media_type", "")): item.get("type", "")
                 for item in after}
    for media_key in sorted(new_types.keys() - old_types.keys()):
        code, media_type = media_key
        label = f"response {code}" + (f" content type {media_type}" if media_type else " schema")
        add("Contract change", "response_media_added", route,
            f"Documented {label} added.", "Absent", new_types[media_key] or "Declared")
    for media_key in sorted(old_types.keys() - new_types.keys()):
        code, media_type = media_key
        label = f"response {code}" + (f" content type {media_type}" if media_type else " schema")
        add("Potentially breaking", "response_media_removed", route,
            f"Documented {label} removed.", old_types[media_key] or "Declared", "Absent")
    for media_key in sorted(old_types.keys() & new_types.keys()):
        old_type = old_types[media_key]
        new_type = new_types[media_key]
        if old_type != new_type:
            code, media_type = media_key
            label = f"response {code}" + (f" ({media_type})" if media_type else "")
            add("Potentially breaking", "response_type_changed", route,
                f"Documented {label} schema type changed.",
                old_type or "Not documented", new_type or "Not documented")


def _compare_items(add, route: str, item_kind: str, before: list[dict], after: list[dict], *,
                   location: bool = False, request: bool = False,
                   response: bool = False) -> None:
    old_map = _item_map(before, location=location, response_code=response)
    new_map = _item_map(after, location=location, response_code=response)
    for key in sorted(new_map.keys() - old_map.keys()):
        item = new_map[key]
        name = item.get("name", "")
        if (request or response) and _sensitive(name):
            category = "Security review"
            surface = "response" if response else "request"
            summary = f"Sensitive {surface} field {name} was added; review access and data exposure."
        elif location and IDENTIFIER_PARAMETER.search(
                re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)):
            category = "Security review"
            summary = f"Identifier parameter {name} was added; review object-level authorization."
        elif (request or location) and item.get("required"):
            category = "Potentially breaking"
            summary = f"Required {item_kind} {name} was added."
        else:
            category = "Contract change"
            summary = f"Optional {item_kind} {name} was added."
        add(category, f"{item_kind}_added", route, summary, "Absent", _field_value(item))
    for key in sorted(old_map.keys() - new_map.keys()):
        item = old_map[key]
        name = item.get("name", "")
        if item.get("required") or response:
            category = "Potentially breaking"
        else:
            category = "Contract change"
        add(category, f"{item_kind}_removed", route,
            f"Documented {item_kind} {name} was removed.", _field_value(item), "Absent")
    for key in sorted(old_map.keys() & new_map.keys()):
        old_item = old_map[key]
        new_item = new_map[key]
        name = new_item.get("name", "")
        old_type = old_item.get("type") or "unknown"
        new_type = new_item.get("type") or "unknown"
        if old_type != new_type:
            add("Potentially breaking", f"{item_kind}_type_changed", route,
                f"Documented {item_kind} {name} changed type.", old_type, new_type)
        if bool(old_item.get("required")) != bool(new_item.get("required")):
            became_required = bool(new_item.get("required"))
            if (request or location) and became_required:
                category = "Potentially breaking"
            elif response and not became_required:
                category = "Potentially breaking"
            else:
                category = "Contract change"
            add(category, f"{item_kind}_requiredness_changed", route,
                f"Documented {item_kind} {name} is now {'required' if became_required else 'optional'}.",
                "Required" if old_item.get("required") else "Optional",
                "Required" if new_item.get("required") else "Optional")

