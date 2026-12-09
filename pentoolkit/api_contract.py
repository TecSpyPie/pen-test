"""Offline OpenAPI/Swagger contract inventory and review cues.

The parser reads local JSON/YAML documents only. It follows internal JSON
Pointers in the document, never fetches external references, and stores a
redacted endpoint/parameter summary instead of the source document.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
WRITE_METHODS = {"put", "post", "patch", "delete"}
ID_PARAMETER = re.compile(
    r"(?:^|[_-])(?:id|user_?id|tenant_?id|account_?id|order_?id|object_?id|resource_?id)$",
    re.I,
)
SENSITIVE_FIELDS = {"role", "roles", "isadmin", "admin", "tenantid", "ownerid",
                    "userid", "permissions", "accountid"}
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(access[_-]?token|refresh[_-]?token|session(?:id)?|csrf(?:[_-]?token)?|"
    r"token|secret|password|api[_-]?key|authorization|credential)\b"
    r"(\s*[:=]\s*)[^\s,;&]+"
)
LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{40,}\b")
PLACEHOLDER_HOST_RE = re.compile(r"[{}]")
MAX_OPERATIONS = 5000
MAX_PARAMETERS = 100
MAX_SCHEMA_FIELDS = 100
INVENTORY_VERSION = 2


def _text(value, limit: int = 500) -> str:
    result = html.unescape(str(value or ""))
    result = re.sub(r"<[^>]*>", " ", result)
    result = re.sub(r"[\x00-\x1f\x7f]+", " ", result)
    result = " ".join(result.split())
    result = SECRET_ASSIGNMENT_RE.sub(r"\1\2[REDACTED]", result)
    result = LONG_TOKEN_RE.sub("[REDACTED]", result)
    result = re.sub(r"(?i)\b(cookie|set-cookie)\s*:\s*([^=;\s]+)=([^;\s]+)",
                    r"\1: \2=[REDACTED_COOKIE]", result)
    return EMAIL_RE.sub("[REDACTED_EMAIL]", result)[:limit]


def safe_path(value) -> str:
    path = _text(value, 1200).split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    parts = []
    for part in path.split("/"):
        if EMAIL_RE.fullmatch(part):
            part = "[REDACTED_EMAIL]"
        elif LONG_TOKEN_RE.fullmatch(part):
            part = "[REDACTED]"
        parts.append(part)
    return "/".join(parts)[:1200]


def safe_server(value) -> str:
    raw = _text(value, 1200)
    if not raw:
        return ""
    if raw.startswith("./"):
        return "." + safe_path(raw[1:])
    if raw.startswith("../"):
        return ".." + safe_path(raw[2:])
    if raw.startswith("/") and not raw.startswith("//"):
        return safe_path(raw)
    candidate = raw if "://" in raw or raw.startswith("//") else "//" + raw
    authority = re.match(r"^([a-z][a-z0-9+.-]*:)?//([^/?#]*)(.*)$", candidate, re.I)
    if authority:
        prefix = authority.group(1) or ""
        host_port = authority.group(2).rsplit("@", 1)[-1]
        candidate = prefix + "//" + host_port + authority.group(3)
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return candidate.split("?", 1)[0].split("#", 1)[0]
    if not host:
        return safe_path(parsed.path)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port else "")
    path = safe_path(parsed.path or "/")
    prefix = f"{parsed.scheme.lower()}://" if parsed.scheme else "//"
    return (prefix + netloc + path)[:1200]


def server_host(value: str) -> str:
    try:
        sanitized = safe_server(value)
        if sanitized.startswith(("/", "./", "../")):
            return ""
        parsed = urlsplit(sanitized if sanitized.startswith(("//", "http://", "https://"))
                          else "//" + sanitized)
        host = parsed.hostname or ""
        # Accessing .port validates the authority too. A templated or malformed
        # port is uncertain scope even when its hostname looks concrete.
        _ = parsed.port
        if not host or PLACEHOLDER_HOST_RE.search(parsed.netloc):
            return ""
        return host.casefold()
    except ValueError:
        return ""


def _load_document(content: bytes, filename: str) -> tuple[dict, str]:
    suffix = Path(filename).suffix.casefold()
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml
            from yaml.events import AliasEvent
        except ImportError:
            raise ValueError("YAML import is unavailable in this build. Export the spec as JSON.") from None

        class LimitedSafeLoader(yaml.SafeLoader):
            def __init__(self, stream):
                super().__init__(stream)
                self._alias_count = 0

            def compose_node(self, parent, index):
                if self.check_event(AliasEvent):
                    self._alias_count += 1
                    if self._alias_count > 50:
                        raise yaml.YAMLError("YAML alias limit exceeded")
                return super().compose_node(parent, index)

        try:
            document = yaml.load(content.decode("utf-8-sig"), Loader=LimitedSafeLoader)
        except (UnicodeDecodeError, yaml.YAMLError, RecursionError) as exc:
            raise ValueError(f"Could not read OpenAPI YAML: {exc}") from None
        return document, "YAML"
    try:
        document = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read OpenAPI JSON: {exc}") from None
    return document, "JSON"


def _pointer(document: dict, ref: str):
    if not isinstance(ref, str) or not ref.startswith("#/" ):
        return None
    current = document
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _has_external_refs(document: dict, value=None) -> bool:
    """Detect external refs without fetching them or expanding YAML alias cycles."""
    stack = [document if value is None else value]
    seen_objects = set()
    seen_refs = set()
    visited = 0
    while stack:
        current = stack.pop()
        visited += 1
        if visited > 2_000:
            return True
        if isinstance(current, dict):
            identity = id(current)
            if identity in seen_objects:
                continue
            seen_objects.add(identity)
            ref = current.get("$ref")
            if isinstance(ref, str):
                if not ref.startswith("#"):
                    return True
                if ref.startswith("#/") and ref not in seen_refs:
                    seen_refs.add(ref)
                    target = _pointer(document, ref)
                    if isinstance(target, (dict, list)):
                        stack.append(target)
            stack.extend(current.values())
        elif isinstance(current, list):
            identity = id(current)
            if identity in seen_objects:
                continue
            seen_objects.add(identity)
            stack.extend(current)
    return False


def _resolve(document: dict, value, depth: int = 0, seen: set[str] | None = None):
    if not isinstance(value, dict) or "$ref" not in value or depth >= 16:
        return value
    ref = value.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return value
    seen = set() if seen is None else seen
    if ref in seen:
        return {}
    target = _pointer(document, ref)
    if not isinstance(target, dict):
        return {}
    seen = seen | {ref}
    merged = dict(target)
    merged.update({key: item for key, item in value.items() if key != "$ref"})
    return _resolve(document, merged, depth + 1, seen)


def _schema_type(document: dict, schema) -> str:
    schema = _resolve(document, schema)
    if not isinstance(schema, dict):
        return ""
    value = schema.get("type", "")
    if isinstance(value, list):
        value = "/".join(str(item) for item in value[:4])
    if not value and isinstance(schema.get("$ref"), str):
        value = schema["$ref"].rsplit("/", 1)[-1]
    return _text(value, 80)


def _schema_fields(document: dict, schema, prefix: str = "", depth: int = 0,
                   seen: set[str] | None = None) -> list[dict]:
    if depth >= 5 or not isinstance(schema, dict):
        return []
    ref = schema.get("$ref")
    seen = set() if seen is None else seen
    if isinstance(ref, str):
        if ref in seen:
            return []
        resolved = _resolve(document, schema, seen=seen)
        if not isinstance(resolved, dict) or resolved == schema:
            return []
        return _schema_fields(document, resolved, prefix, depth + 1, seen | {ref})
    fields = []
    required = set(schema.get("required", [])) if isinstance(schema.get("required"), list) else set()
    properties = schema.get("properties", {})
    if isinstance(properties, dict):
        for name, child in properties.items():
            if len(fields) >= MAX_SCHEMA_FIELDS:
                break
            name_text = _text(name, 100)
            full_name = f"{prefix}.{name_text}" if prefix else name_text
            fields.append({"name": full_name, "type": _schema_type(document, child),
                           "required": name in required})
            fields.extend(_schema_fields(document, _resolve(document, child), full_name,
                                         depth + 1, seen))
            fields = fields[:MAX_SCHEMA_FIELDS]
    for variant in ("allOf", "oneOf", "anyOf"):
        for child in schema.get(variant, []) if isinstance(schema.get(variant), list) else []:
            fields.extend(_schema_fields(document, child, prefix, depth + 1, seen))
            fields = fields[:MAX_SCHEMA_FIELDS]
    items_schema = schema.get("items")
    if isinstance(items_schema, dict):
        item_prefix = f"{prefix}[]" if prefix else "[]"
        fields.extend(_schema_fields(document, items_schema, item_prefix, depth + 1, seen))
        fields = fields[:MAX_SCHEMA_FIELDS]
    return fields


def _security(document: dict, operation: dict) -> tuple[str, list[str], list[str]]:
    marker = object()
    requirements = operation.get("security", document.get("security", marker))
    if requirements is marker or not isinstance(requirements, list):
        return "Not declared", [], []
    if not requirements:
        return "Anonymous allowed", [], []
    names = sorted({str(name) for requirement in requirements[:100] if isinstance(requirement, dict)
                    for name in list(requirement)[:30]})
    scopes = sorted({str(scope) for requirement in requirements[:100] if isinstance(requirement, dict)
                     for values in list(requirement.values())[:30] if isinstance(values, list)
                     for scope in values[:100]})
    if any(not requirement for requirement in requirements[:100] if isinstance(requirement, dict)):
        return "Anonymous allowed", [_text(name, 100) for name in names[:30]], \
            [_text(scope, 100) for scope in scopes[:100]]
    return "Required", [_text(name, 100) for name in names[:30]], \
        [_text(scope, 100) for scope in scopes[:100]]


def _security_schemes(document: dict, version: str) -> list[dict]:
    if version == "Swagger 2.0":
        schemes = document.get("securityDefinitions", {})
    else:
        schemes = (document.get("components", {}) or {}).get("securitySchemes", {})
    result = []
    if isinstance(schemes, dict):
        for name, config in list(schemes.items())[:100]:
            if not isinstance(config, dict):
                continue
            flows = config.get("flows", {})
            flow_names = list(flows)[:20] if isinstance(flows, dict) else []
            if config.get("flow"):
                flow_names.append(config.get("flow"))
            scope_names = set()
            if isinstance(flows, dict):
                for flow in list(flows.values())[:20]:
                    if isinstance(flow, dict) and isinstance(flow.get("scopes"), dict):
                        scope_names.update(list(flow["scopes"])[:100])
            scopes = config.get("scopes", {})
            if isinstance(scopes, dict):
                scope_names.update(list(scopes)[:100])
            result.append({"name": _text(name, 100), "type": _text(config.get("type", ""), 50),
                           "scheme": _text(config.get("scheme", ""), 50),
                           "in": _text(config.get("in", ""), 30),
                           "bearer_format": _text(config.get("bearerFormat", ""), 50),
                           "flows": sorted({_text(value, 50) for value in flow_names})[:20],
                           "scopes": sorted({_text(value, 100) for value in scope_names})[:100]})
    return result


def _servers(document: dict, version: str) -> list[str]:
    if version == "Swagger 2.0":
        host = _text(document.get("host", ""), 250)
        if not host:
            return []
        base = safe_path(document.get("basePath", "/"))
        schemes = document.get("schemes", [])
        schemes = [str(item).lower() for item in schemes if str(item).lower() in {"http", "https"}]
        schemes = schemes or ["https"]
        return [safe_server(f"{scheme}://{host}{base}") for scheme in schemes[:5]]
    servers = document.get("servers", [])
    if not isinstance(servers, list):
        return []
    return [safe_server(item.get("url", "")) for item in servers[:20]
            if isinstance(item, dict) and item.get("url")]


def _parameters(document: dict, path_item: dict, operation: dict, version: str) -> tuple[list[dict], list[dict]]:
    raw = []
    for collection in (path_item.get("parameters", []), operation.get("parameters", [])):
        if isinstance(collection, list):
            raw.extend(collection)
    merged = {}
    body_fields = []
    for item in raw[:MAX_PARAMETERS * 2]:
        item = _resolve(document, item)
        if not isinstance(item, dict):
            continue
        location = _text(item.get("in", ""), 30).lower()
        if location == "body":
            schema = _resolve(document, item.get("schema", {}))
            body_fields.extend(_schema_fields(document, schema))
            continue
        if not location and not item.get("name"):
            continue
        name = _text(item.get("name", ""), 120)
        if not name:
            continue
        schema = _resolve(document, item.get("schema", {}))
        key = (name.casefold(), location)
        merged[key] = {"name": name, "in": location or "unknown",
                       "required": bool(item.get("required", False) or location == "path"),
                       "type": _schema_type(document, schema or item)}

    if version != "Swagger 2.0":
        request_body = _resolve(document, operation.get("requestBody", {}))
        content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
        if isinstance(content, dict):
            for media in list(content.values())[:10]:
                if isinstance(media, dict):
                    body_fields.extend(_schema_fields(document, _resolve(document, media.get("schema", {}))))
                    break
    distinct_fields = {}
    for item in body_fields:
        distinct_fields[item["name"].casefold()] = item
    params = list(merged.values())[:MAX_PARAMETERS]
    fields = list(distinct_fields.values())[:MAX_SCHEMA_FIELDS]
    return params, fields


def _request_content_types(document: dict, operation: dict, version: str) -> list[str]:
    if version == "Swagger 2.0":
        consumes = operation.get("consumes", document.get("consumes", []))
        return sorted({_text(value, 100) for value in consumes[:30]}) if isinstance(consumes, list) else []
    request_body = _resolve(document, operation.get("requestBody", {}))
    content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
    if not isinstance(content, dict):
        return []
    return sorted({_text(value, 100) for value in list(content)[:30]})


def _response_contract(document: dict, operation: dict, version: str) -> tuple[list[str], list[dict], list[dict]]:
    responses = operation.get("responses", {})
    if not isinstance(responses, dict):
        return [], [], []
    response_codes = sorted({_text(code, 30) for code in list(responses)[:100]})
    response_fields = []
    response_types = []
    for code, raw_response in list(responses.items())[:50]:
        response = _resolve(document, raw_response)
        if not isinstance(response, dict):
            continue
        if version == "Swagger 2.0":
            schema = _resolve(document, response.get("schema", {}))
            if isinstance(schema, dict):
                produces = operation.get("produces", document.get("produces", []))
                media_types = produces[:10] if isinstance(produces, list) else [""]
                for media_type in media_types or [""]:
                    response_types.append({"code": _text(code, 30),
                                           "media_type": _text(media_type, 100),
                                           "type": _schema_type(document, schema)})
                for field in _schema_fields(document, schema):
                    response_fields.append({"code": _text(code, 30), **field})
                    if len(response_fields) >= MAX_SCHEMA_FIELDS:
                        break
        else:
            content = response.get("content", {})
            if not isinstance(content, dict):
                continue
            for media_type, media in list(content.items())[:10]:
                if not isinstance(media, dict):
                    continue
                schema = _resolve(document, media.get("schema", {}))
                response_types.append({"code": _text(code, 30),
                                       "media_type": _text(media_type, 100),
                                       "type": _schema_type(document, schema)})
                for field in _schema_fields(document, schema):
                    response_fields.append({"code": _text(code, 30), **field})
                    if len(response_fields) >= MAX_SCHEMA_FIELDS:
                        break
                if len(response_fields) >= MAX_SCHEMA_FIELDS:
                    break
        if len(response_fields) >= MAX_SCHEMA_FIELDS:
            break
    distinct_fields = {}
    for field in response_fields:
        distinct_fields[(field.get("code", ""), field.get("name", "").casefold())] = field
    distinct_types = {(item["code"], item["media_type"]): item for item in response_types}
    return response_codes, list(distinct_fields.values())[:MAX_SCHEMA_FIELDS], \
        list(distinct_types.values())[:MAX_SCHEMA_FIELDS]


def _review_flags(method: str, auth: str, params: list[dict], fields: list[dict]) -> list[str]:
    flags = []
    if auth == "Not declared":
        flags.append("Authentication is not declared; confirm intended access.")
    elif auth == "Anonymous allowed":
        flags.append("Anonymous access is documented; confirm it is intentional.")
    if method in WRITE_METHODS and auth != "Required":
        flags.append("Review authentication and authorization for this state-changing operation.")
    if any(ID_PARAMETER.search(re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", item.get("name", "")))
           for item in params):
        flags.append("Manually review object-level authorization for identifier parameters (BOLA).")
    sensitive = [item["name"] for item in fields
                 if item.get("name", "").split(".")[-1].casefold().replace("_", "") in SENSITIVE_FIELDS]
    if sensitive:
        flags.append("Review property-level authorization for writable fields: "
                     + ", ".join(sensitive[:8]) + ".")
    return flags


def parse_spec(content: bytes, filename: str) -> dict:
    """Parse an OpenAPI 3.x or Swagger 2.0 document into a bounded inventory."""
    document, source_format = _load_document(content, filename)
    if not isinstance(document, dict):
        raise ValueError("The API description must contain a JSON/YAML object.")
    openapi_version = str(document.get("openapi", ""))
    swagger_version = str(document.get("swagger", ""))
    if openapi_version.startswith("3."):
        version = f"OpenAPI {openapi_version}"
    elif swagger_version == "2.0":
        version = "Swagger 2.0"
    else:
        raise ValueError("Use an OpenAPI 3.x or Swagger 2.0 description.")
    paths = document.get("paths", {})
    if not isinstance(paths, dict):
        raise ValueError("The API description has no valid paths object.")
    servers = _servers(document, version)
    schemes = _security_schemes(document, version)
    operations = []
    truncated = len(paths) > MAX_OPERATIONS
    for raw_path, raw_item in list(paths.items())[:MAX_OPERATIONS]:
        if len(operations) >= MAX_OPERATIONS:
            truncated = True
            break
        path = safe_path(raw_path)
        path_item = _resolve(document, raw_item)
        if not isinstance(path_item, dict):
            continue
        path_servers = _servers({"servers": path_item.get("servers", [])}, "OpenAPI 3.x") \
            if version != "Swagger 2.0" and path_item.get("servers") else servers
        for raw_method, raw_operation in path_item.items():
            method = str(raw_method).casefold()
            if method not in HTTP_METHODS or not isinstance(raw_operation, dict):
                continue
            operation = _resolve(document, raw_operation)
            if not isinstance(operation, dict):
                continue
            operation_servers = _servers({"servers": operation.get("servers", [])}, "OpenAPI 3.x") \
                if version != "Swagger 2.0" and operation.get("servers") else path_servers
            auth, auth_schemes, auth_scopes = _security(document, operation)
            params, fields = _parameters(document, path_item, operation, version)
            flags = _review_flags(method, auth, params, fields)
            tags = operation.get("tags", [])
            responses = operation.get("responses", {})
            response_codes, response_fields, response_types = _response_contract(
                document, operation, version)
            operations.append({
                "method": method.upper(),
                "path": path,
                "operation_id": _text(operation.get("operationId", ""), 160),
                "summary": _text(operation.get("summary", ""), 300),
                "tags": [_text(tag, 80) for tag in tags[:20]] if isinstance(tags, list) else [],
                "auth": auth,
                "auth_schemes": auth_schemes,
                "auth_scopes": auth_scopes,
                "parameters": params,
                "request_fields": fields,
                "request_content_types": _request_content_types(document, operation, version),
                "response_count": len(responses) if isinstance(responses, dict) else 0,
                "response_codes": response_codes,
                "response_fields": response_fields,
                "response_types": response_types,
                "schema_refs_incomplete": _has_external_refs(
                    document, {"path_item": path_item, "operation": operation}),
                "servers": operation_servers,
                "scope_status": "Unreviewed",
                "zap_alert_matches": 0,
                "review_flags": flags,
            })
            if len(operations) >= MAX_OPERATIONS and len(paths) > len(operations):
                truncated = True
                break
    if not operations:
        raise ValueError("No HTTP operations were found in the API description.")
    info = document.get("info", {}) if isinstance(document.get("info"), dict) else {}
    title = _text(info.get("title", Path(filename).stem), 200)
    return {
        "format": version,
        "source_format": source_format,
        "inventory_version": INVENTORY_VERSION,
        "title": title or "API contract",
        "version": _text(info.get("version", ""), 100),
        "servers": servers,
        "security_schemes": schemes,
        "operations": operations,
        "external_references_not_fetched": True,
        "schema_refs_incomplete": any(
            operation.get("schema_refs_incomplete") for operation in operations),
        "truncated": truncated,
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def path_matches(template: str, concrete: str) -> bool:
    """Match an OpenAPI path template against an observed route path."""
    template = safe_path(template).rstrip("/") or "/"
    concrete = safe_path(concrete).rstrip("/") or "/"
    chunks = re.split(r"(\{[^/{}]+\})", template)
    pattern = "^" + "".join("[^/]+" if part.startswith("{") and part.endswith("}")
                             else re.escape(part) for part in chunks) + "/?$"
    return re.match(pattern, concrete) is not None


def joined_path(server: str, route: str) -> str:
    try:
        base = urlsplit(safe_server(server)).path.rstrip("/")
    except ValueError:
        base = ""
    path = safe_path(route)
    if base and base != "/":
        return safe_path(base + "/" + path.lstrip("/"))
    return path
