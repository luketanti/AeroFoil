"""Read NUP v1 package indexes and optional metadata without opening file contents."""
from dataclasses import dataclass, replace
import hashlib
from io import BytesIO
import os
import struct

from app.constants import APP_TYPE_BASE, APP_TYPE_UPD, APP_TYPE_DLC

# Bound allocations and scan work independently of the size of the game.
MAX_TOC = 64 * 1024**2
MAX_META = 16 * 1024**2
KINDS = (APP_TYPE_BASE, APP_TYPE_UPD, APP_TYPE_DLC)


@dataclass(frozen=True)
class Package:
    title_id: str
    version: int
    kind: str
    meta_offset: int
    meta_size: int
    inferred_base: bool = False


def _check(condition, field):
    if not condition:
        raise ValueError(f"Invalid NUP {field}")


def _read(stream, size):
    data = stream.read(size)
    _check(len(data) == size, "length")
    return data


def _validate_nodes(toc, toc_offset, start, dirs, files, pool, pool_size, blob, length, regions):
    file_start = start + dirs * 24
    children = file_start + files * 80
    slots, remainder = divmod(pool - children, 4)
    # Some writers include the blob's 16-byte alignment padding in the hashed TOC.
    pool_end = pool + pool_size
    _check(slots >= 0 and not remainder and pool_end <= len(toc), "table layout")
    if pool_end < len(toc):
        _check(toc_offset + len(toc) == blob and len(toc) - pool_end < 16
               and not any(toc[pool_end:]), "table padding")
    _check(dirs + files <= 500_000 and slots <= 500_000, "node count")
    total = 0
    used = bytearray(slots)
    for pos in range(start, file_start, 24):
        name, size, first, count = struct.unpack_from("<IIII", toc, pos)
        _check(name + size <= pool_size and first + count <= slots, "directory")
        _check(total + count <= slots and not any(used[first:first + count]), "child range")
        used[first:first + count] = b'\x01' * count
        total += count
    _check(total == slots, "child count")
    for pos in range(children, pool, 4):
        _check(struct.unpack_from("<I", toc, pos)[0] < dirs + files, "child index")

    for pos in range(file_start, children, 80):
        name, n, size, offset, stored, digest, codec, flags = struct.unpack_from(
            "<IIQQQ32sBB", toc, pos)
        _check(name + n <= pool_size and codec in (0, 1) and not flags, "file record")
        if not size:
            _check(not (offset or stored or codec), "empty file")
            continue
        _check(blob <= offset and offset % 16 == 0 and stored and offset + stored <= length,
               "file extent")
        _check(codec or stored == size, "raw extent length")
        regions.append((offset, offset + stored, pos))

    # Identical data extents may be shared. Metadata must never alias file data.
    previous = None
    for region in sorted(regions):
        start, end, pos = region
        if previous and start < previous[1]:
            other = previous[2]
            _check(pos >= 0 and other >= 0 and region[:2] == previous[:2]
                   and toc[pos + 8:pos + 65] == toc[other + 8:other + 65], "overlapping regions")
        previous = region


def _looks_like_merged_program(toc, dirs, files, pool, root, exe, rom):
    """Conservative library heuristic for single-record, flattened dumps."""
    if exe == 0xffffffff or rom == 0xffffffff or len({root, exe, rom}) != 3:
        return False
    # Called only after validating the single package's node tables.
    directories = 48 + 64
    file_start = directories + dirs * 24
    children = file_start + files * 80

    def entries(directory):
        first, count = struct.unpack_from("<II", toc, directories + directory * 24 + 8)
        for i in range(first, first + count):
            yield struct.unpack_from("<I", toc, children + i * 4)[0]

    if not {exe, rom}.issubset(entries(root)):
        return False
    required = {b"main", b"main.npdm", b"rtld", b"sdk"}
    for node in entries(exe):
        if node >= dirs:
            name, n, size = struct.unpack_from("<IIQ", toc, file_start + (node - dirs) * 80)
            if size and n <= 9:
                required.discard(toc[pool + name:pool + name + n])
    if required:
        return False

    pending = [rom]
    visited = {root, exe, rom}
    while pending:
        for node in entries(pending.pop()):
            if node >= dirs:
                if struct.unpack_from("<Q", toc, file_start + (node - dirs) * 80 + 8)[0]:
                    return True
            elif node not in visited:
                visited.add(node)
                pending.append(node)
    return False


def read_packages(stream):
    length = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    magic, header, revision, offset, size, digest, blob, declared, count, flags = struct.unpack(
        "<4sHHQQ32sQQII48x", _read(stream, 128))
    _check(magic == b"NUP\x01" and revision >= 1 and header >= 128 and not flags, "header")
    _check(offset == header and 48 <= size <= MAX_TOC and offset + size <= blob
           and blob % 16 == 0 and blob <= declared == length, "layout")
    stream.seek(offset)
    toc = _read(stream, size)
    _check(hashlib.sha256(toc).digest() == digest, "TOC checksum")
    tag, num, dirs, files, pool, pool_size = struct.unpack_from("<4sIQQQQ", toc)
    _check(tag == b"TOC\x01" and num == count and 0 < count <= 4096
           and 48 + count * 64 <= size, "package table")

    packages = []
    regions = []
    standalone = []
    for pos in range(48, 48 + count * 64, 64):
        tid, root, exe, rom, version, kind, flags, meta, n = struct.unpack_from(
            "<QIIIIBB6xQI", toc, pos)
        _check(tid != 0, "title ID")
        _check(not any(toc[pos + 26:pos + 32]) and not any(toc[pos + 44:pos + 64]), "reserved fields")
        _check(kind < len(KINDS) and flags <= 1 and (not flags or kind == 1), "package type")
        _check(root < dirs and all(i == 0xffffffff or i < dirs for i in (exe, rom)), "root")
        _check(n <= MAX_META and (not meta and not n or blob <= meta <= meta + n <= length),
               "metadata range")
        if n:
            regions.append((meta, meta + n, -1))
        if kind == 1:
            standalone.append(bool(flags))
        packages.append(Package(f"{tid:016X}", version, KINDS[kind], meta, n))

    bases = sum(p.kind == APP_TYPE_BASE for p in packages)
    _check(bases <= 1 and all(flag == (bases == 0) for flag in standalone), "base/update flags")
    _validate_nodes(toc, offset, 48 + count * 64, dirs, files, pool, pool_size, blob, length, regions)
    if (count == 1 and standalone and standalone[0] and packages[0].title_id.endswith("000")
            and _looks_like_merged_program(toc, dirs, files, pool, root, exe, rom)):
        packages[0] = replace(packages[0], inferred_base=True)
    return packages


def _records(data):
    fields = {}
    pos = 0
    while pos < len(data):
        _check(pos + 8 <= len(data), "metadata header")
        tag, reserved, size = struct.unpack_from("<HHI", data, pos)
        pos += 8
        _check(not reserved and pos + size <= len(data), "metadata record")
        if tag <= 10:
            fields[tag] = data[pos:pos + size]
        pos += size
    # The meow reference writer numbers TLVs from zero and always emits a
    # source label (7). In the draft, 7 is a fixed 32-byte build ID.
    writer_icon = fields.get(2, b"").startswith((b"\xff\xd8", b"\x89PNG"))
    if 0 in fields or (7 in fields and len(fields[7]) != 32) or writer_icon:
        return {key + 1: value for key, value in fields.items()}
    return fields


def _localized(data, language, region, default):
    values = {}
    pos = 0
    while pos < len(data):
        n = data[pos]
        pos += 1
        _check(n and pos + n + 4 <= len(data), "locale")
        tag = data[pos:pos + n].decode("utf-8").lower()
        pos += n
        size = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        _check(tag not in values and len(values) < 256 and pos + size <= len(data), "localized record")
        values[tag] = data[pos:pos + size]
        pos += size
    lang = (language or "").lower().replace("_", "-")
    base = lang.split("-")[0]
    for tag in (f"{lang}-{(region or '').lower()}", lang, base):
        if tag in values:
            return values[tag]
    return next((v for k, v in values.items() if k.startswith(base + "-")), default)


def _icon(data):
    from PIL import Image

    try:
        with Image.open(BytesIO(data), formats=["JPEG", "PNG"]) as image:
            if max(image.size) > 2048:
                return None
            output = BytesIO()
            image.convert("RGB").save(output, "JPEG", quality=95)
            return output.getvalue()
    except (OSError, ValueError, Image.DecompressionBombError):
        return None


def read_metadata(stream, language=None, region=None):
    packages = read_packages(stream)
    app = next((p for p in packages if p.kind == APP_TYPE_BASE), packages[0])
    if not app.meta_size:
        return {}
    stream.seek(app.meta_offset)
    fields = _records(_read(stream, app.meta_size))
    fields[5] = _localized(fields.get(9, b""), language, region, fields.get(5))
    icon = _localized(fields.get(10, b""), language, region, fields.get(3))
    result = {}
    for tag, key in ((4, "display_version"), (5, "name"), (6, "publisher")):
        value = fields.get(tag)
        if value and len(value) <= 4096:
            result[key] = value.decode("utf-8").strip()
    if icon:
        image = _icon(icon)
        if image:
            result["icon_bytes"] = image
    if result:
        result.update(title_id=app.title_id, version=app.version)
    return result
