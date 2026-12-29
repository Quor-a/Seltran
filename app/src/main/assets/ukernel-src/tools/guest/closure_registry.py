# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel guest distro closure registry.
# Original clean-room registration/validation for the
# closure data delivered in batches 278/279/281/284/285
# plus the batch 296/297 per-package file listings
# (batch 277 Alpine v3.22 is superseded by 279 v3.24 and
# is not registered). This module only registers and
# validates closure metadata: it does not download,
# install, or assemble a rootfs tree, and no entry here
# is a complete installed base system. The Debian and
# Ubuntu "bash" closures are dependency closures of the
# bash root only, explicitly not a complete base; the
# essential closures are Essential+Priority=required
# root closures, still metadata only (no file list, no
# per-file licence audit, no installed tree).

import json
import re
from pathlib import Path

CLOSURES_DIR = Path(__file__).resolve().parent / "closures"


class ClosureError(ValueError):
    pass


# Registry: file -> pinned expectations. Counts and key
# versions are the batch-pinned口径; validate() recomputes
# totals from the package rows and checks them, so a
# silently edited JSON fails instead of drifting.
REGISTRY = {
    "alpine_closure_v324.json": {
        "batch": 279, "distro": "alpine", "release": "v3.24",
        "scope": "alpine-base root closure",
        "complete_base": False, "installed_tree": False,
        "closure_count": 25,
        "key_versions": {"alpine-base": "3.24.4-r0",
                         "apk-tools": "3.0.15-r0",
                         "musl": "1.2.6-r3",
                         "busybox": "1.37.0-r35",
                         "openrc": "0.63.2-r0"},
    },
    "debian_closure.json": {
        "batch": 278, "distro": "debian13", "release": "trixie",
        "scope": "bash root closure, not a complete base",
        "complete_base": False, "installed_tree": False,
        "closure_count": 13,
        "key_versions": {"bash": "5.2.37-2+b10",
                         "libc6": "2.41-12+deb13u5",
                         "base-files": "13.8+deb13u8"},
    },
    "ubuntu_closure.json": {
        "batch": 281, "distro": "ubuntu2404", "release": "noble",
        "scope": "bash root closure, not a complete base",
        "complete_base": False, "installed_tree": False,
        "closure_count": 14,
        "key_versions": {"bash": "5.2.21-2ubuntu4",
                         "libc6": "2.39-0ubuntu8",
                         "base-files": "13ubuntu10"},
    },
    "debian_essential.json": {
        "batch": 284, "distro": "debian13", "release": "trixie",
        "scope": "Essential+required root closure, "
                 "metadata only, no installed tree",
        "complete_base": False, "installed_tree": False,
        "closure_count": 83, "essential_count": 22,
        "required_count": 33, "roots_count": 33,
        "key_versions": {"apt": "3.0.4", "dpkg": "1.22.22",
                         "bash": "5.2.37-2+b10"},
    },
    "ubuntu_essential.json": {
        "batch": 285, "distro": "ubuntu2404", "release": "noble",
        "scope": "Essential+required root closure, "
                 "metadata only, no installed tree",
        "complete_base": False, "installed_tree": False,
        "closure_count": 95, "essential_count": 23,
        "required_count": 73, "roots_count": 74,
        "key_versions": {"apt": "2.7.14build2",
                         "dpkg": "1.22.6ubuntu6",
                         "bash": "5.2.21-2ubuntu4"},
    },
}

# Superseded data, recorded so it is never re-registered
# by accident: batch 277 pinned Alpine v3.22, replaced
# by batch 279 v3.24 (rootfs口径 3.24.4).
SUPERSEDED = {"alpine_closure.json": "batch 277 v3.22, "
              "superseded by batch 279 v3.24"}

# Per-package file listings (tar entry metadata of the
# downloaded .apk/.deb files), registered separately
# from closures: a listing is not a closure, not a
# complete base, and not an installed tree; packages
# were listed, not installed or run, and per-file
# licence headers were not audited (batches 296/297).
# validate_file_listing() recomputes every pinned total
# from the rows and cross-checks name/version/archive
# bytes (and sha256 where the closure carries it,
# batch 297: 83/83) against the same-distro closure
# pin, so an edited JSON fails. Field names differ per
# format (apk_bytes/apk_sha256 vs deb_bytes/sha256) and
# are pinned per listing, never guessed.
FILE_LISTINGS = {
    "alpine_files.json": {
        "batch": 296, "distro": "alpine", "release": "v3.24",
        "arch": "aarch64",
        "scope": "per-package apk tar entry listing of the "
                 "batch 279 closure, metadata only, "
                 "not installed, per-file licence not audited",
        "complete_base": False, "installed_tree": False,
        "per_file_licence_audited": False,
        "closure_file": "alpine_closure_v324.json",
        "header_fields": ("distro", "release", "arch"),
        "archive_bytes_key": "apk_bytes",
        "closure_archive_bytes_key": "apk_bytes",
        "closure_total_key": "apk_total_bytes",
        "sha256_key": "apk_sha256", "sha_match_required": False,
        "metadata_entry": ".PKGINFO",
        "package_count": 25, "total_entries": 564,
        "type_counts": {"file": 337, "dir": 187, "link": 40},
        "archive_total_bytes": 4544551,
        "entry_total_bytes": 13609678,
        "largest": {"openrc": 171, "alpine-baselayout": 84,
                    "alpine-keys": 59, "alpine-conf": 43},
    },
    "debian_files.json": {
        "batch": 297, "distro": "debian13", "release": "trixie",
        "arch": "arm64",
        "scope": "per-package deb data.tar entry listing of "
                 "the batch 284 essential closure, metadata "
                 "only, not installed, per-file licence not "
                 "audited (copyright entries locatable, "
                 "contents not read)",
        "complete_base": False, "installed_tree": False,
        "per_file_licence_audited": False,
        "closure_file": "debian_essential.json",
        # Batch 297 JSON carries no distro/release/arch
        # header; those come from the batch/closure pin.
        "header_fields": (),
        "archive_bytes_key": "deb_bytes",
        "closure_archive_bytes_key": "size",
        "closure_total_key": "deb_total_bytes",
        "sha256_key": "sha256", "sha_match_required": True,
        "metadata_entry": None, "errors_empty": True,
        "package_count": 83, "total_entries": 6924,
        "type_counts": {"file": 4176, "dir": 2496,
                        "link": 252},
        "archive_total_bytes": 33083960,
        "entry_total_bytes": 143055417,
        "largest": {"perl-base": 744, "passwd": 534,
                    "tzdata": 523, "coreutils": 463},
    },
}
_ENTRY_TYPES = ("file", "dir", "link")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")


def load_closure(filename, directory=None):
    if filename in SUPERSEDED:
        raise ClosureError("superseded closure: %s (%s)"
                           % (filename, SUPERSEDED[filename]))
    if filename not in REGISTRY:
        raise ClosureError("unregistered closure: %s" % filename)
    path = Path(directory or CLOSURES_DIR) / filename
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _check(cond, message):
    if not cond:
        raise ClosureError(message)


def validate_closure(filename, data):
    """Validate one closure dict against its registry pin."""
    pin = REGISTRY[filename]
    packages = data.get("packages") or []
    names = [p.get("name") for p in packages]
    _check(data.get("distro") == pin["distro"],
           "%s distro %r != %r" % (filename, data.get("distro"),
                                   pin["distro"]))
    _check(len(packages) == pin["closure_count"]
           == data.get("closure_count"),
           "%s closure_count %s/%s != pinned %d"
           % (filename, len(packages), data.get("closure_count"),
              pin["closure_count"]))
    _check(len(set(names)) == len(names) and all(names),
           "%s duplicate or empty package name" % filename)
    _check(not data.get("missing"),
           "%s missing not empty: %r" % (filename,
                                         data.get("missing")))
    versions = {p["name"]: p.get("version") for p in packages}
    for name, version in pin["key_versions"].items():
        _check(versions.get(name) == version,
               "%s %s version %r != pinned %r"
               % (filename, name, versions.get(name), version))
    # Recompute totals from rows; header totals must match.
    for total_key, row_key in (("apk_total_bytes", "apk_bytes"),
                               ("installed_total_bytes",
                                "installed_bytes"),
                               ("deb_total_bytes", "size"),
                               ("installed_total_kib",
                                "installed_kib")):
        if total_key in data:
            _check(sum(p[row_key] for p in packages)
                   == data[total_key],
                   "%s %s does not recompute" % (filename,
                                                 total_key))
    if "essential_count" in pin:
        for field, count_key in (("essential", "essential_count"),
                                 ("required", "required_count"),
                                 ("roots", "roots_count")):
            values = data.get(field) or []
            _check(len(values) == pin[count_key],
                   "%s %s count %d != pinned %d"
                   % (filename, field, len(values),
                      pin[count_key]))
            _check(set(values) <= set(names),
                   "%s %s not subset of closure"
                   % (filename, field))
    return {"file": filename, "batch": pin["batch"],
            "distro": pin["distro"], "release": pin["release"],
            "scope": pin["scope"],
            "complete_base": pin["complete_base"],
            "installed_tree": pin["installed_tree"],
            "closure_count": len(packages)}


def validate_all(directory=None):
    """Validate every registered closure; cross-check pairs.

    The bash-root closure must be a same-version subset of
    the essential closure of the same distro/index pin.
    Returns registry summaries in filename order.
    """
    summaries = []
    loaded = {}
    for filename in sorted(REGISTRY):
        data = load_closure(filename, directory)
        loaded[filename] = data
        summaries.append(validate_closure(filename, data))
    for bash_file, essential_file in (
            ("debian_closure.json", "debian_essential.json"),
            ("ubuntu_closure.json", "ubuntu_essential.json")):
        bash, essential = loaded[bash_file], loaded[essential_file]
        _check(bash.get("index_sha256")
               == essential.get("index_sha256"),
               "%s/%s index pin differs" % (bash_file,
                                            essential_file))
        essential_versions = {p["name"]: p["version"]
                              for p in essential["packages"]}
        for pkg in bash["packages"]:
            _check(essential_versions.get(pkg["name"])
                   == pkg["version"],
                   "%s %s not same-version subset of %s"
                   % (bash_file, pkg["name"], essential_file))
    return summaries


def load_file_listing(filename, directory=None):
    if filename in SUPERSEDED:
        raise ClosureError("superseded closure: %s (%s)"
                           % (filename, SUPERSEDED[filename]))
    if filename not in FILE_LISTINGS:
        raise ClosureError("unregistered file listing: %s"
                           % filename)
    path = Path(directory or CLOSURES_DIR) / filename
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def validate_file_listing(filename, data, closure_data=None):
    """Validate one file listing against its registry pin.

    Recomputes package/entry/type/byte totals from the
    rows; when closure_data is given, every package must
    match the closure same name/version/archive bytes
    (and sha256 where the closure carries it) and the
    archive byte total must equal the closure total.
    """
    pin = FILE_LISTINGS[filename]
    packages = data.get("packages") or []
    names = [p.get("name") for p in packages]
    for field in pin["header_fields"]:
        _check(data.get(field) == pin[field],
               "%s %s %r != %r" % (filename, field,
                                   data.get(field), pin[field]))
    _check(len(packages) == pin["package_count"]
           == data.get("package_count"),
           "%s package_count %s/%s != pinned %d"
           % (filename, len(packages),
              data.get("package_count"), pin["package_count"]))
    _check(len(set(names)) == len(names) and all(names),
           "%s duplicate or empty package name" % filename)
    sha_key = pin["sha256_key"]
    _check(len({p.get(sha_key) for p in packages})
           == len(packages)
           and all(_SHA256_RE.match(p.get(sha_key) or "")
                   for p in packages),
           "%s %s not unique sha256 hex" % (filename, sha_key))
    if pin["sha_match_required"]:
        _check(all(p.get("sha_match") is True
                   for p in packages),
               "%s sha_match not true for every package"
               % filename)
    if pin.get("errors_empty"):
        _check(data.get("errors") == [],
               "%s errors not empty: %r"
               % (filename, data.get("errors")))
    type_counts = {kind: 0 for kind in _ENTRY_TYPES}
    total_entries = 0
    entry_total_bytes = 0
    for pkg in packages:
        files = pkg.get("files") or []
        _check(pkg.get("file_count") == len(files),
               "%s %s file_count %r != %d rows"
               % (filename, pkg.get("name"),
                  pkg.get("file_count"), len(files)))
        paths = [f.get("path") for f in files]
        _check(len(set(paths)) == len(paths) and all(paths),
               "%s %s duplicate or empty entry path"
               % (filename, pkg.get("name")))
        if pin["metadata_entry"] is not None:
            _check(pin["metadata_entry"] in paths,
                   "%s %s has no %s entry"
                   % (filename, pkg.get("name"),
                      pin["metadata_entry"]))
        for entry in files:
            _check(entry.get("type") in _ENTRY_TYPES,
                   "%s %s bad entry type %r"
                   % (filename, pkg.get("name"),
                      entry.get("type")))
            size = entry.get("size")
            _check(isinstance(size, int)
                   and not isinstance(size, bool) and size >= 0,
                   "%s %s bad entry size %r"
                   % (filename, entry.get("path"), size))
            path = entry["path"]
            _check(not path.startswith("/")
                   and ".." not in path.split("/"),
                   "%s unsafe entry path %r" % (filename, path))
            type_counts[entry["type"]] += 1
            entry_total_bytes += size
        total_entries += len(files)
    _check(total_entries == pin["total_entries"]
           == data.get("total_entries"),
           "%s total_entries %d/%s != pinned %d"
           % (filename, total_entries,
              data.get("total_entries"), pin["total_entries"]))
    _check(type_counts == pin["type_counts"],
           "%s type counts %r != pinned %r"
           % (filename, type_counts, pin["type_counts"]))
    _check(sum(p[pin["archive_bytes_key"]] for p in packages)
           == pin["archive_total_bytes"],
           "%s archive_total_bytes does not recompute"
           % filename)
    _check(entry_total_bytes == pin["entry_total_bytes"],
           "%s entry_total_bytes %d != pinned %d"
           % (filename, entry_total_bytes,
              pin["entry_total_bytes"]))
    counts = {p["name"]: len(p["files"]) for p in packages}
    for name, count in pin["largest"].items():
        _check(counts.get(name) == count,
               "%s %s entries %r != pinned %d"
               % (filename, name, counts.get(name), count))
    sha256_cross_checked = None
    if closure_data is not None:
        closure = {p["name"]: p
                   for p in closure_data.get("packages") or []}
        _check(set(names) == set(closure),
               "%s package set != %s package set"
               % (filename, pin["closure_file"]))
        sha256_cross_checked = 0
        for pkg in packages:
            row = closure[pkg["name"]]
            _check(pkg.get("version") == row.get("version")
                   and pkg.get(pin["archive_bytes_key"])
                   == row.get(pin["closure_archive_bytes_key"]),
                   "%s %s version/archive bytes != closure row"
                   % (filename, pkg["name"]))
            if row.get("sha256") is not None:
                _check(pkg.get(sha_key) == row["sha256"],
                       "%s %s sha256 != closure index sha256"
                       % (filename, pkg["name"]))
                sha256_cross_checked += 1
        if not sha256_cross_checked:
            sha256_cross_checked = None
        _check(closure_data.get(pin["closure_total_key"])
               == pin["archive_total_bytes"],
               "%s archive total != closure %s"
               % (filename, pin["closure_total_key"]))
    return {"file": filename, "batch": pin["batch"],
            "distro": pin["distro"], "release": pin["release"],
            "arch": pin["arch"], "scope": pin["scope"],
            "complete_base": pin["complete_base"],
            "installed_tree": pin["installed_tree"],
            "per_file_licence_audited":
                pin["per_file_licence_audited"],
            "package_count": len(packages),
            "total_entries": total_entries,
            "type_counts": type_counts,
            "sha256_cross_checked": sha256_cross_checked}


def validate_all_file_listings(directory=None):
    """Validate every registered file listing, cross-checked
    against its pinned closure. Returns summaries in
    filename order."""
    summaries = []
    for filename in sorted(FILE_LISTINGS):
        pin = FILE_LISTINGS[filename]
        data = load_file_listing(filename, directory)
        closure_data = load_closure(pin["closure_file"],
                                    directory)
        summaries.append(validate_file_listing(
            filename, data, closure_data))
    return summaries
