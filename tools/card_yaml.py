"""Zero-dependency Python 3.12+ stdlib YAML subset parser for `card.yaml`.

Supports the full structured YAML subset needed for Causal Bazaar `card.yaml` files:
  - Nested mappings (key: value)
  - Block sequences (- item, including list of mappings or scalars)
  - Inline JSON objects ({...}) and arrays ([...])
  - Literal/folded multiline blocks (| and >)
  - Quoted and unquoted strings, booleans, null, integers, floats
  - `#` full-line and trailing comments outside quotes

Deterministic, pure stdlib, zero third-party packages.
"""

from __future__ import annotations

import json
import re
from typing import Any

_INT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?$")


class CardYAMLParseError(ValueError):
    """Raised when a card.yaml document violates supported YAML syntax."""


def _strip_inline_comment(text: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1].isspace():
                return text[:idx].rstrip()
    return text.rstrip()


def _parse_scalar(raw: str) -> Any:
    val = _strip_inline_comment(raw).strip()
    if val == "":
        return ""
    if val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise CardYAMLParseError(f"Invalid double-quoted scalar: {val}") from exc
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1].replace("''", "'")
    if (val.startswith("{") and val.endswith("}")) or (val.startswith("[") and val.endswith("]")):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            # Handle simple unquoted inline lists like [a, b, c]
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                if not inner:
                    return []
                return [_parse_scalar(part) for part in inner.split(",")]
            raise CardYAMLParseError(f"Invalid inline JSON mapping: {val}")
    if _INT_RE.match(val):
        return int(val)
    if _FLOAT_RE.match(val):
        return float(val)
    return val


def _split_key_value(content: str, line_no: int) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                rest = content[idx + 1 :].strip()
                if key.startswith('"') and key.endswith('"'):
                    key = json.loads(key)
                elif key.startswith("'") and key.endswith("'"):
                    key = key[1:-1]
                if not key:
                    raise CardYAMLParseError(f"Line {line_no}: empty mapping key")
                return key, rest
    raise CardYAMLParseError(f"Line {line_no}: expected 'key: value', got {content!r}")


def loads(text: str) -> Any:
    """Parse a card.yaml string into standard Python dicts, lists, and scalars."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, int, str]] = []  # (line_no, indent, stripped_content)
    for idx, line in enumerate(raw_lines, start=1):
        if "\t" in line[: len(line) - len(line.lstrip(" \t"))]:
            raise CardYAMLParseError(f"Line {idx}: tabs are forbidden in YAML indentation")
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        indent = len(line) - len(stripped)
        tokens.append((idx, indent, stripped))

    if not tokens:
        return {}

    def _consume_block_scalar(start_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        # Capture raw lines directly from raw_lines after start_line_no so blank lines & indentation stay intact.
        start_line_no = tokens[start_idx - 1][0]
        collected: list[str] = []
        block_indent: int | None = None
        last_raw_line_no = start_line_no
        for raw_ln in range(start_line_no + 1, len(raw_lines) + 1):
            raw = raw_lines[raw_ln - 1]
            if not raw.strip():
                collected.append("")
                last_raw_line_no = raw_ln
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            collected.append(raw[min(block_indent, ind) :])
            last_raw_line_no = raw_ln

        while collected and collected[-1] == "":
            collected.pop()

        if style.startswith(">"):
            out = " ".join(part.strip() for part in collected if part.strip())
        else:
            out = "\n".join(collected)

        next_tok = start_idx
        while next_tok < len(tokens) and tokens[next_tok][0] <= last_raw_line_no:
            next_tok += 1
        return out, next_tok

    def _parse_block(pos: int, expected_indent: int) -> tuple[Any, int]:
        if pos >= len(tokens):
            return {}, pos
        _, ind, content = tokens[pos]
        if ind < expected_indent:
            return {}, pos
        if content.startswith("- ") or content == "-":
            return _parse_list(pos, ind)
        return _parse_mapping(pos, ind)

    def _parse_list(pos: int, list_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while pos < len(tokens):
            line_no, ind, content = tokens[pos]
            if ind < list_indent:
                break
            if ind > list_indent:
                raise CardYAMLParseError(f"Line {line_no}: unexpected indentation inside list")
            if not (content.startswith("- ") or content == "-"):
                break
            after = content[1:].strip()
            pos += 1
            if not after:
                if pos < len(tokens) and tokens[pos][1] > list_indent:
                    val, pos = _parse_block(pos, tokens[pos][1])
                    items.append(val)
                else:
                    items.append(None)
                continue
            if after in ("|", "|-", ">", ">-"):
                val, pos = _consume_block_scalar(pos, list_indent, after)
                items.append(val)
                continue
            # Inline single-line mapping inside list item: "- key: val"
            if ": " in after or after.endswith(":"):
                try:
                    k, v = _split_key_value(after, line_no)
                except CardYAMLParseError:
                    items.append(_parse_scalar(after))
                    continue
                item_map: dict[str, Any] = {}
                if v in ("|", "|-", ">", ">-"):
                    item_map[k], pos = _consume_block_scalar(pos, list_indent + 1, v)
                elif v == "":
                    if pos < len(tokens) and tokens[pos][1] > list_indent + 1:
                        item_map[k], pos = _parse_block(pos, tokens[pos][1])
                    else:
                        item_map[k] = None
                else:
                    item_map[k] = _parse_scalar(v)
                if pos < len(tokens) and tokens[pos][1] > list_indent:
                    extra, pos = _parse_mapping(pos, tokens[pos][1])
                    item_map.update(extra)
                items.append(item_map)
            else:
                items.append(_parse_scalar(after))
        return items, pos

    def _parse_mapping(pos: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while pos < len(tokens):
            line_no, ind, content = tokens[pos]
            if ind < map_indent:
                break
            if ind > map_indent:
                raise CardYAMLParseError(f"Line {line_no}: unexpected indentation {ind} > {map_indent}")
            if content.startswith("- ") or content == "-":
                break
            key, rest = _split_key_value(content, line_no)
            pos += 1
            rest_clean = _strip_inline_comment(rest).strip()
            if rest_clean in ("|", "|-", ">", ">-"):
                val, pos = _consume_block_scalar(pos, map_indent, rest_clean)
                mapping[key] = val
            elif rest_clean == "":
                if pos < len(tokens) and tokens[pos][1] > map_indent:
                    val, pos = _parse_block(pos, tokens[pos][1])
                    mapping[key] = val
                elif pos < len(tokens) and tokens[pos][1] == map_indent and (
                    tokens[pos][2].startswith("- ") or tokens[pos][2] == "-"
                ):
                    val, pos = _parse_list(pos, map_indent)
                    mapping[key] = val
                else:
                    mapping[key] = ""
            else:
                mapping[key] = _parse_scalar(rest)
        return mapping, pos

    parsed, final_pos = _parse_block(0, tokens[0][1])
    if final_pos != len(tokens):
        ln = tokens[final_pos][0]
        raise CardYAMLParseError(f"Line {ln}: trailing unparsed YAML content")
    return parsed
