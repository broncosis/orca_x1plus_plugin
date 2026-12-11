# /// script
# dependencies = ["paramiko"]
#
# [tool.orcaslicer.plugin]
# name = "X1Plus Filament Push"
# description = "Push a custom filament profile into an X1Plus-modified printer's AMS catalog over SSH"
# ///
#
# WHAT THIS PLUGIN ACCESSES (security summary -- see README "Security and
# risks" for the user-facing version):
#   - Your computer: ONE folder, ~/.x1plus_orca_plugin/, which holds
#     last_host.txt (the last printer address you used) and, ONLY if you
#     choose "Remember this printer", id_rsa (an SSH private key this plugin
#     generates for itself). On Windows only, if Orca's Python is missing
#     python3.dll, it also holds dll/python3.dll: a generated table that
#     redirects to Orca's own python3XX.dll (no code inside) so the SSH
#     library can load -- see SHIM_DIR below. Nothing else on your computer
#     is read or written. Your own ~/.ssh/ is never touched.
#   - Root password: used for one connection, held in memory only, never
#     saved. Without "Remember", you type it on every push and the plugin
#     keeps no login to the printer at all.
#   - Orca: reads filament presets through Orca's read-only preset API, to
#     pre-fill the form. Nothing is written back to Orca.
#   - Network: SSH (port 22) to the printer address YOU type into the form,
#     and nowhere else. No internet access, no telemetry.
#   - The printer: as root over SSH. Only when you choose to remember the
#     printer (the "Remember this printer" box, or the "Set up SSH key"
#     capability), the plugin appends its PUBLIC key to the PRINTER's
#     /root/.ssh/authorized_keys. Pushing a filament edits
#     /config/screen/userFilaments/<nozzle>.json on the printer (a backup
#     copy is made the first time) and restarts the printer's screen service.
#   - Runs no local commands (no subprocess). The shell commands in this
#     file (mkdir, chmod, grep, touch, echo, test, cp, and the screen-service
#     restart) all run ON THE PRINTER over SSH.
#
# Verified against the real OrcaSlicer plugin-host source (not just docs):
#   - `dependencies` must live in the PEP 723 root section, not nested inside
#     [tool.orcaslicer.plugin] -- Orca's TOML parser only reads it there.
#   - There is no synchronous `orca.host.ui.show_dialog()`. The real API is
#     `orca.host.ui.create_window(html, title, width, height, on_submit,
#     on_close, style)`, which is asynchronous: it returns immediately and
#     delivers the submitted form data via the on_submit callback. So
#     execute() opens the window and returns; the actual deploy work happens
#     inside the on_submit callback (UI thread), in a background thread.
#   - As of Orca's Oct 2026 nightlies, execute() itself runs on a worker
#     thread, not the UI thread. Off the UI thread, any file/process/network
#     access the plugin hasn't been granted yet is denied AND queues a
#     permission popup for later. execute() must therefore stick to the
#     preset bindings and paths declared in orca.request_permissions() --
#     anything else floods Orca with popups (this crashed Orca once).
#   - `orca.ExecutionResult.failure()` requires a leading `orca.PluginResult`
#     status enum argument, not just a message string.
#
# The SSH/merge/push logic itself (X1PlusDeployer below) is the same code
# as x1plus_deploy.py, which has been tested offline against a real
# extracted filament catalog and the real .sig file's header format --
# that part is solid. This file just wraps it in Orca's plugin UI.

import datetime
import hashlib
import html
import json
import os
import re
import sys
import threading
import uuid

import orca


# This plugin's own folder. It is the only place on your computer the
# plugin reads or writes. id_rsa is a key the plugin generates for itself
# (see X1PlusDeployer._ensure_keypair); it is NOT your ~/.ssh key and is
# never sent anywhere -- only its public half is installed on the printer.
KEY_DIR = os.path.expanduser("~/.x1plus_orca_plugin")
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "id_rsa")
LAST_HOST_PATH = os.path.join(KEY_DIR, "last_host.txt")
PUBLIC_KEY_COMMENT = "orca-x1plus-plugin"
# Confirmed live against a real printer: this is what the AMS manual
# filament picker actually reads, one plain JSON file per nozzle diameter,
# keyed by the short display name shown in the picker. An earlier version
# of this plugin instead overrode the signed OFFICIAL catalog via
# X1Plus's filament.filename/.ota_version settings (the mechanism X1Plus
# PR #477 documents) -- that write succeeded and the data was verified
# correct on disk, but had NO visible effect on the picker. Manually
# adding an entry here did, immediately. Whatever the official-catalog
# override actually governs, it isn't the manual picker's material list.
USER_FILAMENTS_DIR = "/config/screen/userFilaments"
NOZZLE_DIAMETERS = ["0.2", "0.4", "0.6", "0.8"]


def _ensure_key_dir():
    """Create KEY_DIR only if it's missing. os.makedirs(exist_ok=True) still
    raises Orca's folder-create permission check when the folder already
    exists, and Orca has no way to pre-grant folder creation, so calling it
    unconditionally would prompt on every run."""
    if not os.path.isdir(KEY_DIR):
        os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)


# --- Windows workaround: Orca's embedded Python has no python3.dll ---------
#
# paramiko needs cryptography, bcrypt and pynacl. On Windows those ship only
# as "abi3" wheels, whose native modules link against python3.dll (the
# stable-ABI forwarder that a normal Python install has next to
# python312.dll). Orca's bundled Python ships python312.dll but not
# python3.dll, so `import paramiko` dies with
#   ImportError: DLL load failed while importing _rust
# even though uv installed everything correctly.
#
# python3.dll contains no code: it is a table that redirects every
# function name to python3XX.dll. So the plugin builds an equivalent table
# itself from the export names of the python3XX.dll already loaded in Orca,
# writes it to SHIM_DIR, adds SHIM_DIR to the DLL search path, and retries
# the import. Nothing is downloaded, and the file contains no machine code.
# Not needed (and not used) on macOS/Linux or on an Orca build that ships
# python3.dll.
SHIM_DIR = os.path.join(KEY_DIR, "dll")
SHIM_PATH = os.path.join(SHIM_DIR, "python3.dll")
_dll_dir_handle = None  # must stay referenced, closing it drops the search dir


def _build_python3_forwarder():
    """Return the bytes of a PE DLL named python3.dll that forwards every
    export of the running python3XX.dll to it."""
    import ctypes
    import struct

    base = sys.dllhandle  # load address of python3XX.dll in this process

    def u16(rva):
        return struct.unpack("<H", ctypes.string_at(base + rva, 2))[0]

    def u32(rva):
        return struct.unpack("<I", ctypes.string_at(base + rva, 4))[0]

    pe = u32(0x3C)
    machine = u16(pe + 4)  # x64 or ARM64: copy whatever Python itself is
    opt = pe + 24
    if u16(opt) != 0x20B:
        raise RuntimeError("unexpected python DLL format (not PE32+)")
    exp = u32(opt + 112)
    n_names, names_at = u32(exp + 24), u32(exp + 32)
    names = sorted({ctypes.string_at(base + u32(names_at + 4 * i)) for i in range(n_names)})

    path_buf = ctypes.create_unicode_buffer(32768)
    ctypes.windll.kernel32.GetModuleFileNameW(ctypes.c_void_p(base), path_buf, len(path_buf))
    target = os.path.splitext(os.path.basename(path_buf.value))[0].encode("ascii")  # b"python312"

    # One read-only section at RVA 0x1000: export directory, address table
    # (each entry points at a "python312.Name" forwarder string inside the
    # export directory, which is what marks it as a forwarder), sorted name
    # table, ordinal table, strings; then an empty base-relocation block so
    # the loader may place the image at any address.
    sec, n = 0x1000, len(names)
    eat = sec + 40
    npt = eat + 4 * n
    ords = npt + 4 * n
    str_base = ords + 2 * n
    strings = bytearray()

    def add(s):
        rva = str_base + len(strings)
        strings.extend(s + b"\0")
        return rva

    dll_name_rva = add(b"python3.dll")
    name_rvas = [add(nm) for nm in names]
    fwd_rvas = [add(target + b"." + nm) for nm in names]
    body = (
        struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, dll_name_rva, 1, n, n, eat, npt, ords)
        + struct.pack(f"<{n}I", *fwd_rvas)
        + struct.pack(f"<{n}I", *name_rvas)
        + struct.pack(f"<{n}H", *range(n))
        + strings
    )
    exp_size = len(body)
    body += b"\0" * (-len(body) % 4)
    reloc_rva = sec + len(body)
    body += struct.pack("<IIHH", sec, 12, 0, 0)

    virt_size = len(body)
    raw_size = (virt_size + 0x1FF) & ~0x1FF
    image_size = sec + ((virt_size + 0xFFF) & ~0xFFF)
    dirs = [(0, 0)] * 16
    dirs[0] = (sec, exp_size)  # export table
    dirs[5] = (reloc_rva, 12)  # base relocations
    headers = (
        b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40)
        + b"PE\0\0"
        # machine, 1 section, no timestamp/symbols, 240-byte optional
        # header, characteristics = executable | large-address-aware | DLL
        + struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, 240, 0x2022)
        + struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B, 14, 0,          # PE32+, linker version
            0, raw_size, 0,        # code / initialized / uninitialized size
            0, sec,                # no entry point, base of code
            0x180000000, 0x1000, 0x200,
            6, 0, 0, 0, 6, 0, 0,   # OS / image / subsystem versions, reserved
            image_size, 0x200, 0,  # image size, header size, checksum
            2, 0x0160,             # GUI; high-entropy VA | dynamic base | NX
            0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )
        + b"".join(struct.pack("<II", *d) for d in dirs)
        + struct.pack("<8sIIIIIIHHI", b".rdata", virt_size, sec, raw_size, 0x200, 0, 0, 0, 0, 0x40000040)
    )
    return headers.ljust(0x200, b"\0") + body.ljust(raw_size, b"\0")


def _import_paramiko_with_python3_shim():
    global _dll_dir_handle
    data = _build_python3_forwarder()
    existing = None
    if os.path.isfile(SHIM_PATH):
        with open(SHIM_PATH, "rb") as f:
            existing = f.read()
    if existing != data:
        _ensure_key_dir()
        if not os.path.isdir(SHIM_DIR):
            os.makedirs(SHIM_DIR, exist_ok=True)
        with open(SHIM_PATH, "wb") as f:
            f.write(data)
    _dll_dir_handle = os.add_dll_directory(SHIM_DIR)
    for name in list(sys.modules):  # drop half-imported packages, then retry
        if name.split(".")[0] in ("paramiko", "cryptography", "bcrypt", "nacl"):
            del sys.modules[name]
    import paramiko as _paramiko
    return _paramiko


_PARAMIKO_IMPORT_ERROR = None
try:
    import paramiko
except ImportError as e:
    paramiko = None
    _PARAMIKO_IMPORT_ERROR = e
    if os.name == "nt" and "DLL load failed" in str(e):
        try:
            paramiko = _import_paramiko_with_python3_shim()
            _PARAMIKO_IMPORT_ERROR = None
        except Exception as e2:
            _PARAMIKO_IMPORT_ERROR = e2


def _paramiko_missing_message():
    return (
        "paramiko (the SSH library this plugin needs) couldn't be loaded in "
        f"Orca's plugin environment: {_PARAMIKO_IMPORT_ERROR}"
    )


class NoSavedKeyError(RuntimeError):
    """No usable saved key for this printer, and no password was given."""

    def __init__(self):
        super().__init__(
            "This printer isn't remembered on this computer. Enter the root "
            "password (tick \"Remember this printer\" if you don't want to "
            "type it next time)."
        )


class X1PlusDeployer:
    """Same logic as x1plus_deploy.py, inlined so this stays a single-file
    plugin. Keep the two in sync if you change one."""

    def __init__(self, host, username="root"):
        self.host = host
        self.username = username

    def _ensure_keypair(self):
        _ensure_key_dir()
        if os.path.exists(PRIVATE_KEY_PATH):
            key = paramiko.RSAKey.from_private_key_file(PRIVATE_KEY_PATH)
        else:
            key = paramiko.RSAKey.generate(4096)
            # Not key.write_private_key_file(): that writes through
            # os.fdopen(fd), which Orca audits as an "open" with no path,
            # so the fs_readwrite grant declared in register_capabilities
            # can't cover it. open() by path (created 0600 via the opener)
            # is covered.
            with open(PRIVATE_KEY_PATH, "w", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
                key.write_private_key(f)
            os.chmod(PRIVATE_KEY_PATH, 0o600)
        return key, f"{key.get_name()} {key.get_base64()} {PUBLIC_KEY_COMMENT}"

    def _connect_key(self):
        # Never creates a key: a key only exists if the user chose
        # "Remember this printer" (or ran the set-up capability).
        if not os.path.exists(PRIVATE_KEY_PATH):
            raise NoSavedKeyError()
        key = paramiko.RSAKey.from_private_key_file(PRIVATE_KEY_PATH)
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(self.host, username=self.username, pkey=key, timeout=15,
                        allow_agent=False, look_for_keys=False)
        return client

    def _connect_password(self, password):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(self.host, username=self.username, password=password, timeout=15,
                        allow_agent=False, look_for_keys=False)
        return client

    @staticmethod
    def _run(client, command, check=True):
        stdin, stdout, stderr = client.exec_command(command)
        exit_status = stdout.channel.recv_exit_status()
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        if check and exit_status != 0:
            raise RuntimeError(f"remote command failed ({exit_status}): {command}\n{out}\n{err}")
        return exit_status, out, err

    def bootstrap(self, password, progress=None):
        _, pubkey_line = self._ensure_keypair()
        if progress:
            progress(f"Connecting to {self.host}...")
        client = self._connect_password(password)
        try:
            # Everything below runs ON THE PRINTER over SSH (self._run is
            # exec_command on the remote side), not on your computer. It
            # adds this plugin's PUBLIC key to the printer's root
            # authorized_keys, once (grep checks it isn't already there).
            self._run(client, "mkdir -p /root/.ssh && chmod 700 /root/.ssh")
            check_cmd = f"grep -qxF '{pubkey_line}' /root/.ssh/authorized_keys 2>/dev/null"
            exit_status, _, _ = self._run(client, check_cmd, check=False)
            if exit_status != 0:
                if progress:
                    progress("Installing public key on printer...")
                self._run(client,
                    f"touch /root/.ssh/authorized_keys && "
                    f"echo '{pubkey_line}' >> /root/.ssh/authorized_keys && "
                    f"chmod 600 /root/.ssh/authorized_keys")
        finally:
            client.close()
        if progress:
            progress("Verifying key-based login...")
        client = self._connect_key()
        client.close()

    def _sftp_get(self, client, path):
        sftp = client.open_sftp()
        try:
            with sftp.open(path, "rb") as f:
                return f.read()
        finally:
            sftp.close()

    def _sftp_put(self, client, path, data):
        sftp = client.open_sftp()
        try:
            with sftp.open(path, "wb") as f:
                f.write(data)
        finally:
            sftp.close()

    def _fetch_user_filaments(self, client, nozzle_diameter):
        """Returns the parsed dict from userFilaments/<nozzle_diameter>.json,
        or {} if the file doesn't exist yet. Confirmed on a real printer:
        a nozzle diameter that's never had a custom filament synced to it
        has no file at all (only 0.4/0.6 existed, not 0.2/0.8) -- that's
        the normal, expected first-use case, not an error."""
        path = f"{USER_FILAMENTS_DIR}/{nozzle_diameter}.json"
        try:
            raw = self._sftp_get(client, path)
        except OSError:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def push(self, short_name, entry, nozzle_diameter, progress=None, confirm_overwrite=None, password=None):
        """Add or update one entry in userFilaments/<nozzle_diameter>.json,
        keyed by short_name -- exactly the string shown in the AMS picker's
        material list. Confirmed live against a real printer: this file is
        what the manual filament picker actually reads. An earlier version
        of this plugin instead overrode the signed official catalog via
        X1Plus's filament.filename/.ota_version settings; that write
        succeeded and the resulting data was verified correct on disk, but
        had no visible effect on the picker -- manually adding an entry
        here did, immediately.

        confirm_overwrite(question: str) -> bool is called only if a
        DIFFERENT existing short_name already uses the same filament_id --
        updating the SAME short_name is never a collision, since
        short_name is this file's own unique key, so that case is just an
        ordinary overwrite with no prompt. filament_id here is one of
        Orca's own locally-generated ids (not a curated, small official
        namespace like Bambu's GFxxx catalog), so an accidental collision
        is a hash coincidence, not a routine case -- this exists as a
        safety net, not an expected everyday prompt.

        confirm_overwrite must not touch UI objects directly if this runs
        on a background thread -- see _run_with_progress's confirm_cb,
        which this is designed to receive.

        password: if given, log in with it for this push only (nothing
        saved anywhere); otherwise use the saved key."""
        if progress:
            progress(f"Connecting to {self.host}...")
        client = self._connect_password(password) if password else self._connect_key()
        try:
            remote_path = f"{USER_FILAMENTS_DIR}/{nozzle_diameter}.json"
            if progress:
                progress(f"Fetching userFilaments/{nozzle_diameter}.json...")
            data = self._fetch_user_filaments(client, nozzle_diameter)

            if short_name not in data:
                fid = entry["filament_id"]
                colliding_name = next((k for k, v in data.items() if v.get("filament_id") == fid), None)
                if colliding_name is not None:
                    question = (
                        f"filament_id {fid!r} is already used by the existing entry "
                        f"{colliding_name!r}.\n\nAdd {short_name!r} as a separate entry anyway?"
                    )
                    if not (confirm_overwrite(question) if confirm_overwrite else False):
                        raise RuntimeError(
                            f"filament_id {fid!r} collides with existing entry {colliding_name!r}, "
                            f"and adding a duplicate wasn't confirmed"
                        )

            data[short_name] = entry

            self._run(client, f"mkdir -p {USER_FILAMENTS_DIR}")
            # One-time safety net, mirroring what worked when this was
            # first verified manually: back up the pre-existing file
            # before ever overwriting it, but only the first time --
            # never clobber an earlier backup with a later (already
            # plugin-modified) copy. Trailing "; true" so a missing
            # source file or an already-existing backup (neither an
            # error) doesn't trip _run's check=True.
            self._run(
                client,
                f"test -f {remote_path} && test ! -f {remote_path}.orca-plugin-backup && "
                f"cp {remote_path} {remote_path}.orca-plugin-backup; true",
            )
            if progress:
                progress("Uploading updated userFilaments entry...")
            self._sftp_put(client, remote_path, json.dumps(data, indent=4).encode("utf-8"))

            if progress:
                progress("Restarting screen service...")
            self._run(client, "/etc/init.d/S99screen_service restart")
        finally:
            client.close()


def _load_last_host():
    """Last successfully-used printer IP/hostname, shared across both
    capabilities. Orca does expose a config store to plugins
    (self.get_config()/self.save_config() on the capability instance,
    verified against PythonPluginBridge.cpp), but it's scoped per capability
    with no shared key -- Bootstrap and Push would each get their own
    independent blob. A plain file next to the SSH key (which we already
    read/write with no special permission handling) is simpler and shared
    naturally between them."""
    try:
        with open(LAST_HOST_PATH, "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def _save_last_host(host):
    host = (host or "").strip()
    if not host:
        return
    try:
        _ensure_key_dir()
        with open(LAST_HOST_PATH, "w", encoding="utf-8") as f:
            f.write(host)
    except OSError:
        pass  # not fatal -- just means we'll ask again next time


# X1Plus firmware targets the X1 / X1 Carbon -- deliberately excludes the
# enterprise X1E, which isn't what this project jailbreaks. Matched against
# printer_model (not preset name), since "Bambu Lab X1" is itself a string
# prefix of "Bambu Lab X1 Carbon" and "Bambu Lab X1E" -- confirmed against
# OrcaSlicer's shipped BBL machine profiles.
X1_PRINTER_MODELS = {"Bambu Lab X1", "Bambu Lab X1 Carbon"}


def _x1_printer_preset_names(bundle):
    """Exact printer-preset names (e.g. "Bambu Lab X1 Carbon 0.4 nozzle",
    one per nozzle-diameter variant) for every X1/X1 Carbon printer preset
    Orca has registered. Used to test a filament's compatible_printers list
    for overlap. Returns an empty set if no X1 printer preset is registered
    at all (e.g. the BBL vendor bundle isn't installed) -- callers should
    treat that as "can't filter" rather than "nothing is compatible"."""
    names = set()
    try:
        collection = bundle.printers
        for name in collection.preset_names():
            preset = collection.find_preset(name)
            if preset is not None and preset.config_value("printer_model") in X1_PRINTER_MODELS:
                names.add(name)
    except Exception:
        pass
    return names


def _parse_compatible_printers(raw):
    """Unserialize Orca's coStrings config format (semicolon-separated,
    double-quoted with backslash escapes whenever an entry contains a space
    -- which every real printer preset name does) into a list of printer
    preset name strings. Confirmed against PrintConfig's
    escape_strings_cstyle serialization, not guessed."""
    if not raw:
        return []
    names = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"|([^;]+)', raw):
        quoted, bare = m.group(1), m.group(2)
        if quoted is not None:
            names.append(quoted.replace('\\"', '"').replace("\\\\", "\\"))
        elif bare and bare.strip():
            names.append(bare.strip())
    return names


def _is_x1_compatible(preset, x1_printer_names):
    """Mirrors Orca's own compatibility rule (Preset::is_compatible_with_printer):
    a filament with no compatible_printers restriction at all is compatible
    with everything, otherwise it must list at least one X1/X1 Carbon
    printer preset. A populated compatible_printers_condition with an empty
    printers list (used by some profiles for nozzle-diameter conditions, not
    model restriction) isn't evaluated -- that expression engine isn't
    exposed to plugins -- so it's treated as compatible rather than
    silently hidden."""
    names = _parse_compatible_printers(preset.config_value("compatible_printers"))
    if not names:
        return True
    return bool(x1_printer_names & set(names))


def _material_display_name(preset_name):
    """Orca's own filament preset names are *not* plain material names --
    confirmed against the real shipped profiles (e.g.
    resources/profiles/BBL/filament/eSUN/eSUN PLA+ @BBL X1C 0.2 nozzle.json):
    Preset::name (what preset_names()/collection.find_preset() key on) is
    literally "<material> @<printer preset name>[ <nozzle> nozzle]" for
    essentially every printer-specific system and vendor preset, not just a
    handful of edge cases (1552 of 1596 BBL filament files use this
    convention). Using that raw name as the AMS short display name produced
    the "material name is the entire profile name" bug reported live against
    a real printer -- e.g. pushing "eSUN PLA+ @BBL X1C 0.2 nozzle" as the
    key/display name instead of just "eSUN PLA+", then *also* getting
    another " @Bambu Lab X1 Carbon {nozzle} nozzle" appended on top of that
    when building the AMS entry's "name" field.

    Also the exact "filament name" input to Orca's own filament_id mint
    formula (see _system_filament_id) -- matched byte-for-byte against
    orca_id_tool.py's BASE_NAME_RE (r"\\s?@.*$"), which is why this strips an
    OPTIONAL leading space before "@" rather than requiring one: Orca's own
    comment there notes names like "Afinia PLA@HS" exist with no space, and
    a mismatched regex here would silently mint the wrong id for those."""
    return re.sub(r"\s?@.*$", "", preset_name)


# Based on work by OrcaSlicer (https://github.com/OrcaSlicer/OrcaSlicer)
# Original license: AGPL-3.0
#
# Deterministic filament_id minting, reimplemented from OrcaSlicer's own
# source (scripts/orca_id_tool.py's generate_filament_id, and
# CreatePresetsDialog.cpp's calculate_md5-based user-filament scheme) --
# NOT guessed. Necessary because a filament this plugin pushed by reading a
# cached/resolved id off disk turned out to carry a PRE-MIGRATION id:
# OrcaSlicer's system filament catalog moved to content-addressed "OF..."
# ids (docs/HLSD/filament_id.md: "No vendor is exempt from the filament_id
# rule"), but the plugin's old disk-cache read (since removed -- see
# _list_filament_profiles) didn't get invalidated when Orca's own catalog re-mints -- confirmed live
# against a real printer: every filament already pushed there carried the
# OLD "P" + md5(name)[:7] scheme, which no longer matches any currently
# loaded system preset, so Orca's own AMS panel silently falls back to
# matching by material type only (this exact fallback is documented as
# deliberate: "a tray or record still holding the old value falls back to
# matching by material type until the user re-selects the filament").
# Computing the id straight from the (vendor, type, name) triple sidesteps
# the cache-staleness problem entirely: it's a pure function of data this
# plugin already reads from Orca's live preset, so it can never go stale
# the way a cached snapshot can.
_FILAMENT_ID_NAMESPACE = uuid.uuid5(
    uuid.UUID("c1f4d9e2-7a3b-5c8d-9e0f-1a2b3c4d5e6f"), "filament_id"
)
_BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _base62_tail(n, length):
    """The low `length` base62 digits of n, most-significant first --
    matches orca_id_tool.py's _base62_tail exactly (pinned by Orca's own
    C++ golden vectors, per that function's docstring)."""
    digits = []
    for _ in range(length):
        digits.append(_BASE62_ALPHABET[n % 62])
        n //= 62
    return "".join(reversed(digits))


def _system_filament_id(vendor, filament_type, material_name):
    """Reimplements orca_id_tool.py's generate_filament_id(): an "OF" + 6
    base62 chars id, deterministic from the product triple alone (no salt,
    no state) -- confirmed byte-for-byte against a real example computed
    both ways: vendor="Jayo", type="PETG", name="Jayo PETG basic" mints
    "OFVhARej" here, which is what Orca's own currently-shipped filament
    library (OrcaFilamentLibrary.opc, confirmed identical between the
    installed copy and the running AppImage's own bundled copy) would
    assign that product now -- not the stale "P61bde26" this plugin had
    been reading off a local disk cache and pushing instead."""
    key = f"filament_product/{vendor}/{filament_type}/{material_name}"
    u = uuid.uuid5(_FILAMENT_ID_NAMESPACE, key)
    return "OF" + _base62_tail(int.from_bytes(u.bytes, "big"), 6)


def _user_filament_id(material_name):
    """Reimplements CreatePresetsDialog.cpp's from-scratch custom-filament
    id scheme: "P" + the first 7 hex chars of MD5(material_name) --
    confirmed against source (calculate_md5(vendor_typr_serial).substr(0,
    7)) and cross-checked against every filament already on a real printer:
    hashlib.md5("Jayo PETG basic")[:7] reproduces "61bde26" exactly, proving
    this -- not a random id -- is genuinely how Orca minted it originally.
    Deterministic, unlike this plugin's old secrets.token_hex()-based
    fallback, so a filament pushed this way resolves to the same id Orca
    itself would assign if the user later creates "the same" filament
    through Orca's own UI."""
    return "P" + hashlib.md5(material_name.encode("utf-8")).hexdigest()[:7]


def _list_filament_profiles():
    """Enumerate every filament profile Orca knows about (system presets and
    the user's own custom ones) that's usable on a Bambu X1/X1 Carbon,
    keyed by display name, with the fields our AMS entry needs. Verified
    against OrcaSlicer's PresetBundle Python bindings (PluginHostPresets.cpp)
    -- unlike the old single-preset guess, preset.config_value() and the
    exact key names here are confirmed against source, not scraped from
    docs.

    Returns (profiles, default_name) where profiles maps
    name -> {"material_name", "type", "vendor", "temp_min", "temp_max",
    "filament_id", "setting_id", "is_user"} (filament_id is "" when the
    preset has no vendor/type to mint from), and default_name is the
    currently-selected preset's name (or "" if that can't be determined, or
    if it got filtered out -- not fatal, the dropdown just opens
    unselected)."""
    profiles = {}
    default_name = ""
    try:
        bundle = orca.host.preset_bundle()
        collection = bundle.filaments
        x1_printer_names = _x1_printer_preset_names(bundle)
        for name in collection.preset_names():
            preset = collection.find_preset(name)
            if preset is None:
                continue
            if x1_printer_names and not _is_x1_compatible(preset, x1_printer_names):
                continue
            is_user = bool(preset.is_user())
            material_name = _material_display_name(name)
            ftype = preset.config_value("filament_type") or ""
            vendor = preset.config_value("filament_vendor") or ""

            # filament_id is computed, not read off disk -- see
            # _system_filament_id/_user_filament_id docstrings for why a
            # disk-cached value goes stale across an Orca filament-id
            # migration (confirmed live: this is what was actually broken).
            if is_user:
                filament_id = _user_filament_id(material_name)
            elif vendor and ftype:
                filament_id = _system_filament_id(vendor, ftype, material_name)
            else:
                filament_id = ""  # missing vendor/type -- can't mint; leave blank

            # setting_id reuses filament_id. Orca's Python preset bindings
            # don't expose setting_id, and the old workaround (spawning
            # `cat`/`ls` on Orca's preset JSON files) crashed Orca once
            # Orca started running execute() on a worker thread: each
            # spawn's pipe open() was denied there and queued its own
            # permission popup -- hundreds per dialog open -- and WebKit
            # aborted creating this plugin's window underneath that stack
            # of modals. The AMS tray match only checks filament_id
            # (get_filament_by_filament_id), and the field stays editable
            # in the form.
            setting_id = filament_id
            profiles[name] = {
                "material_name": material_name,
                "type": ftype,
                "vendor": vendor,
                "temp_min": preset.config_value("nozzle_temperature_range_low") or "",
                "temp_max": preset.config_value("nozzle_temperature_range_high") or "",
                "filament_id": filament_id,
                "setting_id": setting_id,
                "is_user": is_user,
            }
        try:
            default_name = collection.get_selected_preset().name
        except Exception:
            pass
    except Exception:
        pass  # dropdown just opens empty -- not fatal
    return profiles, default_name


def _run_with_progress(title, work_fn):
    """Run work_fn(progress_cb, confirm_cb) on a background thread while
    pumping a pulsing progress dialog on the calling (main/UI) thread.
    Returns (error_str_or_None). work_fn must not touch any UI objects
    itself -- only call progress_cb(str) and, if it needs to ask a
    yes/no question, confirm_cb(str) -> bool.

    confirm_cb does NOT call orca.host.ui.message() directly from the
    worker thread -- that would deadlock. message() marshals to the main
    thread via a wx CallAfter + blocks the caller on a future, which is
    fine when the main thread is running wx's own event loop, but ours
    isn't: this function's own polling loop (pulse() + join()) runs
    synchronously ON the main thread without ever returning to wx's real
    MainLoop, so the CallAfter it schedules would never get dispatched --
    both threads would wait on each other forever. Confirmed by reading
    pulse()'s own implementation: it's just run_on_ui_blocking() called
    inline (since it's already on the main thread), which does nothing to
    pump unrelated queued events. Observed as a genuine hang in testing,
    not a hypothetical.

    Instead, confirm_cb signals a request via a threading.Event and
    blocks the WORKER thread waiting for an answer; this loop -- which
    really is on the main thread, and isn't blocked, just polling -- sees
    the request on its next iteration and shows the dialog itself (safe:
    run_on_ui_blocking() runs it inline when already on the main thread),
    then signals the answer back."""
    style = orca.host.ui.PD_APP_MODAL | orca.host.ui.PD_AUTO_HIDE
    status = {"msg": "Connecting...", "done": False, "error": None,
              "confirm_question": None, "confirm_answer": None}
    confirm_requested = threading.Event()
    confirm_answered = threading.Event()

    def progress_cb(msg):
        status["msg"] = msg

    def confirm_cb(question):
        status["confirm_question"] = question
        confirm_answered.clear()
        confirm_requested.set()
        confirm_answered.wait()
        return status["confirm_answer"]

    def worker():
        try:
            work_fn(progress_cb, confirm_cb)
        except Exception as e:
            status["error"] = str(e)
        finally:
            status["done"] = True

    with orca.host.ui.create_progress_dialog(title, status["msg"], maximum=0, style=style) as progress_dlg:
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        while not status["done"]:
            if confirm_requested.is_set():
                confirm_requested.clear()
                question = status["confirm_question"]
                status["confirm_answer"] = bool(
                    question is not None and orca.host.ui.message(question, title=title, buttons="yes_no") == "yes"
                )
                confirm_answered.set()
                continue
            if not progress_dlg.pulse(status["msg"]):
                status["error"] = "Cancelled"
                break
            t.join(timeout=0.2)

    return status["error"]


def _profile_options_html(profiles, default_name):
    def option(name):
        selected = " selected" if name == default_name else ""
        escaped = html.escape(name)
        return f'<option value="{escaped}"{selected}>{escaped}</option>'

    user_names = sorted(n for n, p in profiles.items() if p["is_user"])
    system_names = sorted(n for n, p in profiles.items() if not p["is_user"])
    parts = ['<option value="">-- choose a profile, or fill in the fields below manually --</option>']
    if user_names:
        parts.append('<optgroup label="Your custom profiles">')
        parts.extend(option(n) for n in user_names)
        parts.append("</optgroup>")
    if system_names:
        parts.append('<optgroup label="System profiles">')
        parts.extend(option(n) for n in system_names)
        parts.append("</optgroup>")
    return "\n".join(parts)


def _nozzle_diameter_options_html(default_diameter="0.4"):
    return "\n".join(
        f'<option value="{d}"{" selected" if d == default_diameter else ""}>{d} mm</option>'
        for d in NOZZLE_DIAMETERS
    )


def _build_push_dialog_html(profiles, default_name, default_host=""):
    # Embedded inside a <script> tag, not an HTML attribute, so only the
    # "</script" escape below is needed (no HTML-attribute quoting concerns).
    profiles_json = json.dumps(profiles).replace("</", "<\\/")
    default_name_json = json.dumps(default_name)
    options_html = _profile_options_html(profiles, default_name)
    nozzle_options_html = _nozzle_diameter_options_html()
    host_attr = html.escape(default_host, quote=True)

    return f"""
<html><body style="font-family: var(--orca-font); background: var(--orca-bg); color: var(--orca-fg); padding: 12px;">
<style>
  label {{ display: block; margin-top: 10px; font-size: 12px; color: var(--orca-muted); }}
  select, input {{ width: 100%; box-sizing: border-box; padding: 6px; margin-top: 2px;
          background: var(--orca-bg); color: var(--orca-fg); border: 1px solid var(--orca-border); }}
  button {{ margin-top: 16px; padding: 8px 16px; background: var(--orca-accent);
           color: var(--orca-accent-fg); border: none; cursor: pointer; }}
  small {{ display: block; margin-top: 2px; font-size: 11px; color: var(--orca-muted); }}
</style>
<label>Printer IP / hostname<input id="host" value="{host_attr}"></label>
<label>Root password (leave blank if this printer is remembered)
  <input id="password" type="password"></label>
<label style="display:flex; gap:6px; align-items:flex-start;">
  <input id="remember" type="checkbox" style="width:auto; margin-top:2px;">
  <span>Remember this printer. Installs an SSH key so you won't need the
  password next time. The key is a root login to the printer, saved in
  ~/.x1plus_orca_plugin/. Leave unticked to use the password for this push
  only and save nothing.</span></label>
<hr>
<label>Filament profile (from Orca)
  <select id="profile" onchange="applyProfile()">
{options_html}
  </select>
</label>
<label>Filament display name (shown in the AMS picker)<input id="name" value=""></label>
<label>Type (PLA / PETG / ABS / TPU / PETG-CF / ...)<input id="type" value=""></label>
<label>Vendor<input id="vendor" value=""></label>
<label>Nozzle diameter
  <select id="nozzle_diameter">
{nozzle_options_html}
  </select>
  <small>userFilaments is stored one file per nozzle diameter on the
  printer -- only the size(s) actually used before will already exist;
  others get created fresh.</small>
</label>
<label>Nozzle temp min (C)<input id="temp_min" type="number" value=""></label>
<label>Nozzle temp max (C)<input id="temp_max" type="number" value=""></label>
<label>filament_id (a unique id, e.g. P1a2b3c4)<input id="filament_id" value=""
    placeholder="leave blank to auto-generate">
  <small>Auto-filled when it could be recovered for this profile.
  Otherwise leave blank -- a unique one will be generated for you (this
  is Orca's own local id scheme, not Bambu's official catalog).</small></label>
<label>setting_id (optional)<input id="setting_id" value="" placeholder="leave blank to match filament_id"></label>
<button onclick="submitForm()">Push to AMS</button>
<script>
var PROFILES = {profiles_json};

function applyProfile() {{
  var name = document.getElementById('profile').value;
  var p = PROFILES[name];
  if (!p) return;
  // Orca's preset name for anything printer/vendor-specific is
  // "<material> @<printer>[ <nozzle> nozzle]" (Preset::name, not a plain
  // material name) -- use the stripped material_name here so the AMS
  // display name isn't the whole profile name doubled up with the
  // "@Bambu Lab X1 Carbon ... nozzle" suffix added below on submit.
  document.getElementById('name').value = p.material_name || name;
  document.getElementById('type').value = p.type || '';
  document.getElementById('vendor').value = p.vendor || '';
  document.getElementById('temp_min').value = p.temp_min || '';
  document.getElementById('temp_max').value = p.temp_max || '';
  // Only overwrite these when they were actually recovered for this
  // profile -- otherwise leave whatever the user already typed alone
  // rather than clobbering it with blank.
  if (p.filament_id) {{ document.getElementById('filament_id').value = p.filament_id; }}
  if (p.setting_id) {{ document.getElementById('setting_id').value = p.setting_id; }}
}}

function submitForm() {{
  orca.submit({{
    host: document.getElementById('host').value,
    password: document.getElementById('password').value,
    remember: document.getElementById('remember').checked,
    name: document.getElementById('name').value,
    type: document.getElementById('type').value,
    vendor: document.getElementById('vendor').value,
    nozzle_diameter: document.getElementById('nozzle_diameter').value,
    temp_min: document.getElementById('temp_min').value,
    temp_max: document.getElementById('temp_max').value,
    filament_id: document.getElementById('filament_id').value,
    setting_id: document.getElementById('setting_id').value,
  }});
}}

// Prefill from the currently-selected Orca preset, if any, on open.
(function() {{
  var defaultName = {default_name_json};
  if (defaultName && PROFILES[defaultName]) {{
    document.getElementById('profile').value = defaultName;
    applyProfile();
  }}
}})();
</script>
</body></html>
"""


class PushFilamentToX1Plus(orca.script.ScriptPluginCapabilityBase):
    def get_name(self):
        return "X1Plus: Push filament to AMS"

    def execute(self):
        if paramiko is None:
            return orca.ExecutionResult.failure(
                orca.PluginResult.FatalError,
                _paramiko_missing_message(),
            )

        profiles, default_name = _list_filament_profiles()

        # create_window() does NOT auto-close when on_submit fires -- confirmed
        # against source, it returns a handle with its own .close() method
        # that the caller is expected to call. Leaving this uncaptured left
        # the form window stuck open indefinitely after every submission,
        # stacking against whatever result message tried to show on top of
        # it -- the likely cause of the plugin appearing to hang.
        self._window = orca.host.ui.create_window(
            html=_build_push_dialog_html(profiles, default_name, default_host=_load_last_host()),
            title="Push filament to X1Plus AMS",
            width=460,
            height=640,
            style=orca.host.ui.WINDOW_MODAL,
            on_submit=self._on_submit,
            on_close=lambda: None,
        )
        # create_window is async -- the real work happens in _on_submit once
        # the user submits the form. Nothing to wait for here.
        return orca.ExecutionResult.success("Dialog opened")

    def _close_window(self):
        try:
            self._window.close()
        except Exception:
            pass

    def _on_submit(self, result):
        self._close_window()  # close the form immediately, before any slow work
        try:
            temp_min = int(result["temp_min"])
            temp_max = int(result["temp_max"])
        except (KeyError, ValueError):
            orca.host.ui.message("Nozzle temps must be numbers", title="X1Plus Filament Push")
            return

        short_name = result["name"]
        nozzle_diameter = result.get("nozzle_diameter") or "0.4"
        # _user_filament_id, not a random id: matches what Orca itself would
        # mint for this material if the user creates "the same" filament
        # through Orca's own UI later (see its docstring).
        filament_id = result.get("filament_id") or _user_filament_id(short_name)
        setting_id = result.get("setting_id") or filament_id
        entry = {
            "base_id": None,
            "filament_id": filament_id,
            "filament_is_support": False,
            "filament_type": result["type"],
            "filament_vendor": result["vendor"],
            "inherits": None,
            "name": f"{short_name} @Bambu Lab X1 Carbon {nozzle_diameter} nozzle",
            "nickname": None,
            "nozzle_hrc": 3,
            "nozzle_temperature": [temp_min, temp_max],
            "setting_id": setting_id,
            "update_time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "version": "1.0.0.0",
        }

        deployer = X1PlusDeployer(result["host"])

        password = result.get("password") or ""
        remember = bool(result.get("remember"))

        def work(progress_cb, confirm_cb):
            # confirm_cb is _run_with_progress's thread-safe handoff -- it
            # must NOT be replaced with a direct orca.host.ui.message()
            # call here, that would deadlock (see _run_with_progress).
            if password and remember:
                # Install the key first, then push with it.
                deployer.bootstrap(password, progress=progress_cb)
                deployer.push(short_name, entry, nozzle_diameter, progress=progress_cb, confirm_overwrite=confirm_cb)
            elif password:
                # Password for this push only: no key created, nothing
                # added to the printer's authorized_keys, nothing saved.
                deployer.push(short_name, entry, nozzle_diameter, progress=progress_cb,
                              confirm_overwrite=confirm_cb, password=password)
            else:
                try:
                    deployer.push(short_name, entry, nozzle_diameter, progress=progress_cb, confirm_overwrite=confirm_cb)
                except paramiko.AuthenticationException:
                    # The saved key exists but this printer doesn't accept it
                    # (never remembered here, or access was revoked).
                    raise NoSavedKeyError()

        error = _run_with_progress("X1Plus Filament Push", work)
        if error:
            orca.host.ui.message(error, title="X1Plus Filament Push failed")
        else:
            _save_last_host(result["host"])
            orca.host.ui.message(
                f"Pushed {short_name!r} to the AMS picker ({nozzle_diameter} mm)", title="X1Plus Filament Push"
            )


class BootstrapX1Plus(orca.script.ScriptPluginCapabilityBase):
    def get_name(self):
        return "X1Plus: Set up SSH key (run once per printer)"

    def execute(self):
        if paramiko is None:
            return orca.ExecutionResult.failure(
                orca.PluginResult.FatalError,
                _paramiko_missing_message(),
            )

        host_attr = html.escape(_load_last_host(), quote=True)
        bootstrap_html = f"""
        <html><body style="font-family: var(--orca-font); background: var(--orca-bg); color: var(--orca-fg); padding: 12px;">
        <label>Printer IP / hostname<input id="host" value="{host_attr}" style="width:100%"></label><br>
        <label>Root password (used once, never stored)<input id="password" type="password" style="width:100%"></label><br>
        <button onclick="orca.submit({{host: document.getElementById('host').value, password: document.getElementById('password').value}})">Bootstrap</button>
        </body></html>
        """
        self._window = orca.host.ui.create_window(
            html=bootstrap_html,
            title="X1Plus: SSH key setup",
            width=360,
            height=220,
            style=orca.host.ui.WINDOW_MODAL,
            on_submit=self._on_submit,
            on_close=lambda: None,
        )
        return orca.ExecutionResult.success("Dialog opened")

    def _close_window(self):
        try:
            self._window.close()
        except Exception:
            pass

    def _on_submit(self, result):
        self._close_window()  # close the form immediately, before any slow work
        if not result or not result.get("password"):
            orca.host.ui.message("A root password is required to bootstrap.", title="X1Plus: SSH key setup")
            return

        deployer = X1PlusDeployer(result["host"])
        error = _run_with_progress(
            "X1Plus: SSH key setup",
            lambda progress_cb, confirm_cb: deployer.bootstrap(result["password"], progress=progress_cb),
        )
        if error:
            orca.host.ui.message(error, title="X1Plus: SSH key setup failed")
        else:
            _save_last_host(result["host"])
            orca.host.ui.message(f"SSH key installed on {result['host']}", title="X1Plus: SSH key setup")


@orca.plugin
class X1PlusPlugin(orca.base):
    def register_capabilities(self):
        # Declares everything this plugin does on your computer, so Orca
        # shows it in ONE prompt at load time (saved in .install_state.json)
        # instead of failing or prompting mid-run. Only callable here, during
        # plugin discovery (PythonPluginBridge.cpp raises otherwise).
        #   fs_read / fs_readwrite: the two files in KEY_DIR, by exact path
        #     (read the key + last host; write them the first time).
        #   threading: the background thread that does the SSH work so
        #     Orca's UI doesn't freeze.
        # Not declarable here: the SSH connection, because its target is the
        # printer address typed into the form. Orca asks about that once
        # per printer address on first connect.
        try:
            orca.request_permissions(
                fs_read=[PRIVATE_KEY_PATH, LAST_HOST_PATH, SHIM_PATH],
                fs_readwrite=[PRIVATE_KEY_PATH, LAST_HOST_PATH, SHIM_PATH],
                threading=True,
            )
        except Exception:
            pass  # older Orca build without this API -- reads just fall back to per-event prompts
        orca.register_capability(BootstrapX1Plus)
        orca.register_capability(PushFilamentToX1Plus)
