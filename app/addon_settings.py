"""Manifest-defined configuration, kept outside the uploaded package."""
import json
from pathlib import Path
import tempfile

from app.addons import IDENTIFIER


def _validate(field, value):
    kind = field["type"]
    if kind == "boolean":
        valid = type(value) is bool
    elif kind == "integer":
        valid = type(value) is int and field["min"] <= value <= field["max"]
    elif kind == "path":
        valid = (isinstance(value, str) and len(value) <= 4096 and "\x00" not in value
                 and (not value or Path(value).is_absolute() and ".." not in Path(value).parts))
    elif kind == "select":
        valid = value in field["options"]
    else:
        valid = isinstance(value, str) and len(value) <= 4096
    if not valid:
        raise ValueError(f"Invalid value for {field['key']}")
    return value


def schema(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("Invalid settings schema")
    fields = manifest.get("settings", {})
    if not isinstance(fields, dict) or len(fields) > 40:
        raise ValueError("Invalid settings schema")
    result = {}
    for key, spec in fields.items():
        if not IDENTIFIER.fullmatch(key) or not isinstance(spec, dict):
            raise ValueError("Invalid setting")
        kind = spec.get("type")
        label = spec.get("label", key)
        if not isinstance(label, str) or kind not in ("text", "secret", "integer", "boolean", "select", "path"):
            raise ValueError("Invalid field type or label")
        field = {"key": key, "type": kind, "label": label}
        default = ""
        if kind == "path":
            role = spec.get("role")
            if role not in ("library", "watch", "download", "library_destination"):
                raise ValueError("Invalid location role")
            field["role"] = role
        elif kind == "integer":
            low, high = spec.get("min", -2147483648), spec.get("max", 2147483647)
            if type(low) is not int or type(high) is not int or low > high:
                raise ValueError("Invalid integer range")
            field.update(min=low, max=high)
            default = max(low, min(0, high))
        elif kind == "boolean":
            default = False
        elif kind == "select":
            choices = spec.get("options")
            if not isinstance(choices, list) or not choices or not all(isinstance(v, str) for v in choices):
                raise ValueError("Expected a list of choices")
            field["options"] = choices
            default = choices[0]
        elif kind == "secret" and spec.get("default"):
            raise ValueError("Do not include secrets in manifests")
        field["default"] = _validate(field, spec.get("default", default))
        result[key] = field
    return result


class Preferences:
    def __init__(self, package, path):
        self.path = Path(path)
        self.fields = schema(json.loads((package / "addon.json").read_text(encoding="utf-8")))
        saved = json.loads(self.path.read_text(encoding="utf-8")) if self.path.is_file() else {}
        if not isinstance(saved, dict):
            raise ValueError("Invalid saved settings")
        self.saved_keys = set(saved)
        self.values = {k: _validate(field, saved.get(k, field["default"])) for k, field in self.fields.items()}

    def public_fields(self):
        visible = []
        for key, field in self.fields.items():
            value = self.values[key]
            if field.get("role") == "library_destination":
                from app.addon_storage import library_paths
                options = [""] + [str(path) for path in library_paths()]
                visible.append(dict(field, type="select", options=options, value=value if value in options else ""))
            elif field["type"] == "secret":
                visible.append(dict(field, configured=bool(value)))
            else:
                visible.append(dict(field, value=value))
        return visible

    def updated(self, changes):
        if not isinstance(changes, dict) or not changes or changes.keys() - self.fields.keys():
            raise ValueError("Invalid settings")
        values = self.values.copy()
        for key, value in changes.items():
            values[key] = _validate(self.fields[key], value)
            if self.fields[key].get("role") == "library_destination" and value:
                from app.addon_storage import library_paths
                if Path(value) not in library_paths():
                    raise ValueError("Unknown library")
        return values

    def write(self, values):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        output = tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False)
        temp = Path(output.name)
        try:
            with output:
                output.write(json.dumps(values).encode())
            temp.replace(self.path)
        finally:
            temp.unlink(missing_ok=True)
