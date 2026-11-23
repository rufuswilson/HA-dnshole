"""Generate Supervisor form labels and choices from the HaGeZi catalog."""
import json
from pathlib import Path
import re

from catalog import HAGEZI

APP = Path(__file__).resolve().parent


def build_translations(definition):
    groups, labels = definition["groups"], definition["display"]
    grouped = {item for choices in groups.values() for item in choices}
    lines = ["configuration:", "  advertised_url:", "    name: Advertised URL",
             "  hagezi:", "    name: HaGeZi lists",
             '    description: "HaGeZi lists are GPL-3.0. Review their license and redistribution terms at https://github.com/hagezi/dns-blocklists before sharing generated lists."',
             "    fields:"]
    for group in groups:
        lines.extend([f"      {group}:", f"        name: {json.dumps(labels[group], ensure_ascii=False)}"])
    for list_id in definition["lists"]:
        if list_id not in grouped:
            lines.extend([f"      {list_id}:", f"        name: {json.dumps(labels[list_id], ensure_ascii=False)}"])
    lines.extend([
        "  sources:",
        "    name: Custom sources",
        "    fields:",
        "      url:",
        "        name: Source URL",
        "      required:",
        "        name: Required source",
        "  allowlist:",
        "    name: Allowlist",
        "  refresh_hours:",
        "    name: Refresh interval (hours)",
        "  allow_private_sources:",
        "    name: Allow private network sources",
    ])
    return "\n".join(lines) + "\n"


def update_schema(config, definition):
    for group, ids in definition["groups"].items():
        labels = [definition["display"][list_id] for list_id in ids]
        if len(labels) != len(set(labels)) or any(label == "off" or "|" in label or "\n" in label for label in labels):
            raise ValueError(f"invalid or duplicate display labels in {group}")
        value = "list(off|" + "|".join(labels) + ")"
        pattern = r"(?m)^(    " + re.escape(group) + r': )"list\([^\n]*\)"$'
        config, count = re.subn(pattern, lambda match: match.group(1) + json.dumps(value, ensure_ascii=False), config)
        if count != 1:
            raise ValueError(f"could not update schema for {group}")
    return config


def main():
    config = APP / "config.yaml"
    config.write_text(update_schema(config.read_text(encoding="utf-8"), HAGEZI), encoding="utf-8")
    (APP / "translations" / "en.yaml").write_text(build_translations(HAGEZI), encoding="utf-8")


if __name__ == "__main__":
    main()
