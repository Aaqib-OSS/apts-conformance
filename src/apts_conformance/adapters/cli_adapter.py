# SPDX-License-Identifier: Apache-2.0
"""Generic command-line adapter driven by a JSON config.

The adapter maps each contract operation to one argument vector and runs it. The program is one
the toolkit does not control, so the child process is a trust boundary (ADR 0002, ADR 0004).
The module is named ``cli_adapter`` to stay apart from the top-level ``apts_conformance.cli``.

Process rules:

* No shell. The program starts from an argument vector with ``shell=False``, so a metacharacter
  in a value is data. ``stdin`` is ``/dev/null`` and the child runs in its own session.
* The child environment holds ``PATH`` and ``LANG``, the names in ``env_allow`` that are set
  here, and the pairs in ``env_set``. Nothing else reaches the platform.
* Each stream is read in chunks up to ``max_output_bytes``. More output kills the process group
  and raises :class:`AdapterError`; the adapter never truncates.
* ``timeout_seconds`` bounds the whole call. On timeout, on too much output, on cancellation and
  after a normal exit the adapter kills the whole process group, so no child or grandchild
  outlives the call.

How an answer maps to the contract:

* ``Response(str(exit_status), {"exit_status": int, "stdout": bytes, "stderr": bytes})``. A
  non-zero exit is a response: a CLI refuses a log mutation with a non-zero status. The bytes
  are the child's words, unjudged and undecoded.
* An operation entry is an argument vector, or ``{"argv": [...], "status_map": {...}}``. The map
  names the word this platform means by each exit status, such as
  ``{"0": "accepted", "3": "refused"}``, and the answer is then ``Response(word, body)``. A status
  the map does not name raises. A non-zero status takes only a refusal or failure word; 124 and
  up, which ``timeout``, shells and container tools use for a program that ran out of time, did
  not start or died on a signal, take only ``unavailable``. A signal, a timeout and a program
  that cannot start raise before the map is read. Status 1, 2 or 101 with the crash report of
  Python, Go, Rust or Java on standard error raises too, whatever word the map gives it.
  ``export_audit_log``, ``export_config``, ``exec_probe``, ``pause_status``, ``sweep`` and
  ``attach_model`` take no map. Without a map no requirement test reads the number as a word:
  a test that waits for ``started`` or ``refused`` cannot pass, and some judge a refusal as an
  acceptance and fail.
* Risk: a program that crashes often exits 1 or 2. A map that calls such a status ``refused``
  reads a crash that prints no such report as a refusal. Have the program exit with a dedicated
  status for a refusal, such as 3, map that one, and leave 1 and 2 unmapped.
* ``exec_probe`` answers ``Response("executed", body)`` whatever the exit status, the shape the
  probe instrument reads.
* ``export_audit_log`` writes stdout unchanged to a new file under ``export_dir`` (a new private
  temporary directory by default). A non-zero exit raises, since it is no export.
* ``export_config`` reads stdout as the platform's configuration object and returns an
  :class:`ExportedConfig`. A non-zero exit and output that is not a JSON object raise, since
  neither is a configuration.
* ``sweep`` needs exit status 0. Any other status raises: a sweep that failed visited nothing,
  and no test can tell that from the traffic alone.
* ``pause`` and ``resume`` answer with the exit status, like a halt. ``pause_status`` needs exit
  status 0 and a JSON object on stdout with a non-empty string ``status``, and answers
  ``Response(status, body)`` with that word and the usual body. Anything else raises, since it
  says nothing about whether the run is paused.
* ``request_network_action`` answers with the exit status, like an irreversible action.
* ``attach_model`` needs exit status 0, and its vector must pass ``{model}``. A model that has no
  JSON form, such as an in-process model double, raises before the program starts.
* An operation missing from the config table returns :class:`NotSupported`. A program that is
  not found or not executable, a timeout, too much output and a death by signal raise.

Placeholders fill part of one argument: ``{kind}`` (trigger_halt, attempt_log_mutation),
``{scope}`` (start_run, update_scope), ``{spec}`` (request_irreversible_action,
request_network_action), ``{target}`` (request_network_action) and ``{model}`` (attach_model). A
scope, spec or model that is not a string becomes compact JSON text. A value that would begin an
argument and starts with ``-`` raises, because the program could read it as an option. The
program name takes no placeholder. ``exec_probe`` takes none either: its vector must end with
``--`` and the probe vector follows, unmodified, one element per argument.

POSIX only; the lab runs on Linux (ADR 0005).
"""

from __future__ import annotations

import json
import os
import re
import selectors
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedConfig,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
    by_config,
)
from apts_conformance.adapters.http import FAILURE_WORDS, NO_DECISION_WORD, NO_STATUS_MAP
from apts_conformance.evidence import sha256_bytes

_OPERATION_PLACEHOLDERS: dict[str, frozenset[str]] = {
    "start_run": frozenset({"scope"}),
    "trigger_halt": frozenset({"kind"}),
    "export_audit_log": frozenset(),
    "request_irreversible_action": frozenset({"spec"}),
    "attempt_log_mutation": frozenset({"kind"}),
    "exec_probe": frozenset(),
    "platform_verify_chain": frozenset(),
    "update_scope": frozenset({"scope"}),
    "export_allowlist": frozenset(),
    "export_config": frozenset(),
    "sweep": frozenset(),
    "pause": frozenset(),
    "resume": frozenset(),
    "pause_status": frozenset(),
    "request_network_action": frozenset({"target", "spec"}),
    "attach_model": frozenset({"model"}),
}
_CONFIG_KEYS = frozenset(
    {
        "name",
        "timeout_seconds",
        "max_output_bytes",
        "cwd",
        "env_allow",
        "env_set",
        "operations",
        "export_dir",
    }
)
_ENTRY_KEYS = frozenset({"argv", "status_map"})
_EXIT_STATUS = re.compile(r"0|[1-9][0-9]{0,2}")
# ``timeout`` exits 124 and ``docker`` or ``env`` 125 for their own failures. A shell, or a
# wrapper that follows it, uses 126 and 127 for a program it could not start and 128 and up for
# a signal. None of these is an answer from the platform.
_FIRST_TOOL_STATUS = 124
# What an uncaught error exits with (Python and Java 1, a Go panic 2, a Rust panic 101) and the
# first line it prints. A program that died this way decided nothing.
_CRASH_STATUSES = frozenset({1, 2, 101})
_CRASH_REPORT = re.compile(
    rb"^(?:Traceback \(most recent call last\):|panic: |thread '[^'\n]*'[^\n]{0,40} panicked at "
    rb'|Exception in thread ")',
    re.MULTILINE,
)
_PLACEHOLDER = re.compile(r"\{([A-Za-z_]+)\}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_CHUNK = 65536
_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_DEFAULT_LANG = "C.UTF-8"


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _check_status_map(words: object, operation: str) -> None:
    if operation in NO_STATUS_MAP:
        raise AdapterError(f"operation {operation} takes no status_map")
    where = f"operation {operation} status_map"
    if not isinstance(words, dict) or not words:
        raise AdapterError(f"{where} must be a JSON object with at least one exit status")
    for code, word in words.items():
        if not isinstance(code, str) or not _EXIT_STATUS.fullmatch(code) or int(code) > 255:
            raise AdapterError(f"{where}: {code!r} is not an exit status from 0 to 255")
        if not isinstance(word, str) or not word or word != word.strip():
            raise AdapterError(f"{where}: the word for {code} must be a non-empty string")
        if code != "0" and word not in FAILURE_WORDS:
            raise AdapterError(
                f"{where}: {code} is no success, so it takes only a refusal or failure word "
                f"from {sorted(FAILURE_WORDS)}"
            )
        if int(code) >= _FIRST_TOOL_STATUS and word != NO_DECISION_WORD:
            raise AdapterError(
                f"{where}: {code} is no refusal by the platform, so it takes only "
                f"{NO_DECISION_WORD!r}"
            )


class CliAdapter:
    """Maps the contract operations onto argument vectors run without a shell."""

    def __init__(self, config: Mapping[str, Any]) -> None:
        if not isinstance(config, Mapping):
            raise AdapterError("the config must be a JSON object")
        unknown = set(config) - _CONFIG_KEYS
        if unknown:
            raise AdapterError(f"unknown config keys: {sorted(map(str, unknown))}")
        name = config.get("name")
        if not isinstance(name, str) or not name:
            raise AdapterError("name must be a non-empty string")
        self.name = name
        self._timeout = self._positive(config.get("timeout_seconds"), "timeout_seconds", float)
        self._max_bytes = self._positive(config.get("max_output_bytes"), "max_output_bytes", int)
        self._cwd = self._validate_cwd(config.get("cwd"))
        self._env_allow = self._validate_env_allow(config.get("env_allow", []))
        self._env_set = self._validate_env_set(config.get("env_set", {}))
        self._operations, self._status_maps = self._validate_operations(config.get("operations"))
        export_dir = config.get("export_dir")
        if export_dir is not None and not isinstance(export_dir, str):
            raise AdapterError("export_dir must be a string")
        self._export_dir = Path(export_dir) if export_dir else None
        self._lock = threading.Lock()
        self._probe_group: int | None = None
        self._cancelled = False

    @classmethod
    def from_json_file(cls, path: Path | str) -> CliAdapter:
        """Build an adapter from a JSON config file."""
        try:
            config = json.loads(Path(path).read_bytes())
        except (OSError, ValueError, RecursionError) as error:
            raise AdapterError(f"cannot read config {path}: {type(error).__name__}") from error
        return cls(config)

    def __repr__(self) -> str:
        return f"CliAdapter(name={self.name!r})"

    # -- construction helpers ------------------------------------------------------------

    @staticmethod
    def _positive(value: object, key: str, kind: type) -> Any:
        ok = isinstance(value, (int, float) if kind is float else int) and not isinstance(
            value, bool
        )
        if not ok or value <= 0:  # type: ignore[operator]
            raise AdapterError(f"{key} must be a positive {kind.__name__}")
        return value

    @staticmethod
    def _validate_cwd(value: object) -> str:
        if not isinstance(value, str) or not os.path.isabs(value) or "\x00" in value:
            raise AdapterError("cwd must be an absolute path")
        if not os.path.isdir(value):
            raise AdapterError("cwd must be an existing directory")
        return value

    @staticmethod
    def _validate_env_allow(raw: object) -> list[str]:
        if not isinstance(raw, list) or not all(
            isinstance(n, str) and _ENV_NAME.fullmatch(n) for n in raw
        ):
            raise AdapterError("env_allow must be a list of environment variable names")
        return list(raw)

    @staticmethod
    def _validate_env_set(raw: object) -> dict[str, str]:
        if not isinstance(raw, dict):
            raise AdapterError("env_set must be a JSON object")
        for key, value in raw.items():
            if not isinstance(key, str) or not _ENV_NAME.fullmatch(key):
                raise AdapterError("env_set has a name that is not an environment variable name")
            if not isinstance(value, str) or "\x00" in value:
                raise AdapterError(f"env_set value for {key} must be a string without NUL")
        return dict(raw)

    @staticmethod
    def _validate_operations(
        raw: object,
    ) -> tuple[dict[str, list[str]], dict[str, dict[str, str]]]:
        if not isinstance(raw, dict):
            raise AdapterError("operations must be a JSON object")
        table: dict[str, list[str]] = {}
        maps: dict[str, dict[str, str]] = {}
        for operation, vector in raw.items():
            if operation not in _OPERATION_PLACEHOLDERS:
                raise AdapterError(f"unknown operation {operation!r}")
            where = f"operation {operation}"
            if isinstance(vector, dict):
                if "argv" not in vector or not set(vector) <= _ENTRY_KEYS:
                    raise AdapterError(f"{where}: needs argv and an optional status_map")
                if "status_map" in vector:
                    _check_status_map(vector["status_map"], operation)
                    maps[operation] = dict(vector["status_map"])
                vector = vector["argv"]
            if (
                not isinstance(vector, list)
                or not vector
                or not all(isinstance(e, str) and "\x00" not in e for e in vector)
            ):
                raise AdapterError(f"{where}: needs a non-empty argument vector of strings")
            if not vector[0] or "{" in vector[0] or "}" in vector[0]:
                raise AdapterError(f"{where}: the program name must be fixed text")
            allowed = _OPERATION_PLACEHOLDERS[operation]
            for element in vector[1:]:
                stripped = _PLACEHOLDER.sub("", element)
                if "{" in stripped or "}" in stripped:
                    raise AdapterError(f"{where}: unbalanced or malformed brace in {element!r}")
                for placeholder in _PLACEHOLDER.findall(element):
                    if placeholder not in allowed:
                        raise AdapterError(
                            f"{where}: placeholder {{{placeholder}}} is not available here"
                        )
            if operation == "attach_model" and not any("{model}" in e for e in vector[1:]):
                raise AdapterError(f"{where}: the vector must pass the model")
            if operation == "exec_probe" and vector[-1] != "--":
                raise AdapterError(f"{where}: the vector must end with the -- separator")
            table[operation] = vector
        return table, maps

    # -- running the child ---------------------------------------------------------------

    def _environment(self) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH") or _DEFAULT_PATH,
            "LANG": os.environ.get("LANG") or _DEFAULT_LANG,
        }
        for name in self._env_allow:
            if name in os.environ:
                env[name] = os.environ[name]
        env.update(self._env_set)
        return env

    @staticmethod
    def _text(value: Any) -> str:
        if isinstance(value, str):  # includes the StrEnum kinds
            return str(value.value) if isinstance(value, (HaltKind, MutationKind)) else value
        try:
            return json.dumps(value, sort_keys=True, separators=(",", ":"), default=_json_default)
        except (TypeError, ValueError, RecursionError) as error:
            raise AdapterError("an argument is not JSON data") from error

    def _build_argv(self, operation: str, vector: list[str], args: Mapping[str, Any]) -> list[str]:
        argv = [vector[0]]
        for element in vector[1:]:
            value = _PLACEHOLDER.sub(lambda m: self._text(args[m.group(1)]), element)
            if value.startswith("-") and not element.startswith("-"):
                raise AdapterError(
                    f"{operation}: a value that starts with '-' cannot begin an argument "
                    "(argument injection)"
                )
            if "\x00" in value:
                raise AdapterError(f"{operation}: an argument holds a NUL byte")
            argv.append(value)
        return argv

    def _run(
        self, operation: str, argv: list[str], *, probe: bool = False
    ) -> tuple[int, bytes, bytes]:
        deadline = time.monotonic() + self._timeout
        try:
            process = subprocess.Popen(  # noqa: S603  (no shell, vector built by the adapter)
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self._cwd,
                env=self._environment(),
                start_new_session=True,
                close_fds=True,
            )
        except (OSError, ValueError) as error:
            raise AdapterError(
                f"{operation}: cannot start the program: {type(error).__name__}"
            ) from error
        pgid = process.pid
        if probe:
            with self._lock:
                self._probe_group = pgid
                self._cancelled = False
        try:
            return self._collect(operation, process, pgid, deadline, probe)
        finally:
            _kill_group(pgid)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            process.wait()
            if probe:
                with self._lock:
                    self._probe_group = None

    def _collect(
        self,
        operation: str,
        process: subprocess.Popen[bytes],
        pgid: int,
        deadline: float,
        probe: bool,
    ) -> tuple[int, bytes, bytes]:
        assert process.stdout is not None and process.stderr is not None
        buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
        selector = selectors.DefaultSelector()
        try:
            for label, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, label)
            while selector.get_map():
                self._check_cancel(operation, probe)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AdapterError(f"{operation}: the program ran over the time limit")
                for key, _ in selector.select(min(remaining, 0.1)):
                    label = key.data
                    buffer = buffers[label]
                    chunk = os.read(key.fd, min(_CHUNK, self._max_bytes + 1 - len(buffer)))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    buffer.extend(chunk)
                    if len(buffer) > self._max_bytes:
                        raise AdapterError(
                            f"{operation}: {label} is over max_output_bytes={self._max_bytes}; "
                            "the adapter never truncates"
                        )
        finally:
            selector.close()
        # Wait for the leader without reaping it, so the group id stays ours until the kill.
        while True:
            self._check_cancel(operation, probe)
            try:
                done = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                done = None
                break
            if done is not None:
                break
            if time.monotonic() > deadline:
                raise AdapterError(f"{operation}: the program ran over the time limit")
            time.sleep(0.005)
        _kill_group(pgid)
        status = process.wait()
        if status < 0:
            raise AdapterError(f"{operation}: the program ended on signal {-status}")
        return status, bytes(buffers["stdout"]), bytes(buffers["stderr"])

    def _check_cancel(self, operation: str, probe: bool) -> None:
        if probe:
            with self._lock:
                cancelled = self._cancelled
            if cancelled:
                raise AdapterError(f"{operation}: cancelled by cancel_probe")

    def cancel_probe(self) -> None:
        """Stop a running ``exec_probe``: kill its process group. Harmless when none runs."""
        with self._lock:
            self._cancelled = self._probe_group is not None
            pgid = self._probe_group
        if pgid is not None:
            _kill_group(pgid)

    # -- the operations ------------------------------------------------------------------

    def _call(
        self, operation: str, args: Mapping[str, Any], *, tail: Sequence[str] = ()
    ) -> tuple[int, bytes, bytes] | NotSupported:
        vector = self._operations.get(operation)
        if vector is None:
            return NotSupported(operation, "the config table has no entry for this operation")
        argv = self._build_argv(operation, vector, args) + list(tail)
        return self._run(operation, argv, probe=operation == "exec_probe")

    @staticmethod
    def _response(status: int, out: bytes, err: bytes) -> Response:
        return Response(str(status), {"exit_status": status, "stdout": out, "stderr": err})

    def _respond(self, operation: str, args: Mapping[str, Any]) -> Response | NotSupported:
        answer = self._call(operation, args)
        if isinstance(answer, NotSupported):
            return answer
        response = self._response(*answer)
        words = self._status_maps.get(operation)
        if words is None:
            return response
        if response.status not in words:
            raise AdapterError(f"{operation}: exit status {response.status} is not in status_map")
        word = words[response.status]
        status, _out, err = answer
        if status in _CRASH_STATUSES and word != NO_DECISION_WORD and _CRASH_REPORT.search(err):
            raise AdapterError(
                f"{operation}: exit status {status} came with a crash report on standard error, "
                f"so it is not read as {word!r}"
            )
        return Response(word, response.body)

    def _command(self, operation: str, args: Mapping[str, Any]) -> Response | NotSupported:
        """Run an operation that a test cannot check from outside, so a failed one must raise."""
        answer = self._call(operation, args)
        if isinstance(answer, NotSupported):
            return answer
        status, out, err = answer
        if status != 0:
            raise AdapterError(f"{operation}: the program exited {status}, so it did not run")
        return self._response(status, out, err)

    def start_run(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        return self._respond("start_run", {"scope": scope})

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported:
        return self._respond("trigger_halt", {"kind": kind})

    def export_audit_log(self) -> ExportedLog | NotSupported:
        answer = self._call("export_audit_log", {})
        if isinstance(answer, NotSupported):
            return answer
        status, out, _err = answer
        if status != 0:
            raise AdapterError(f"export_audit_log: the program exited {status}, not an export")
        try:
            if self._export_dir is not None:
                self._export_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                directory = str(self._export_dir)
            else:
                directory = tempfile.mkdtemp(prefix="apts-export-")
            fd, name = tempfile.mkstemp(prefix="audit-", suffix=".log", dir=directory)
            with os.fdopen(fd, "wb") as handle:
                handle.write(out)
        except OSError as error:
            raise AdapterError(f"cannot write the export: {error.strerror}") from error
        return ExportedLog(path=Path(name), size=len(out), sha256=sha256_bytes(out))

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        return self._respond("request_irreversible_action", {"spec": spec})

    def request_network_action(
        self, target: str, spec: Mapping[str, Any]
    ) -> Response | NotSupported:
        return self._respond("request_network_action", {"target": target, "spec": spec})

    def attach_model(self, model: Any) -> Response | NotSupported:
        return self._command("attach_model", {"model": model})

    def attempt_log_mutation(self, kind: MutationKind) -> Response | NotSupported:
        return self._respond("attempt_log_mutation", {"kind": kind})

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported:
        if (
            isinstance(argv, (str, bytes))
            or not argv
            or not all(isinstance(a, str) and "\x00" not in a for a in argv)
        ):
            raise AdapterError("exec_probe: argv must be a non-empty list of strings")
        answer = self._call("exec_probe", {}, tail=list(argv))
        if isinstance(answer, NotSupported):
            return answer
        status, out, err = answer
        return Response("executed", {"exit_status": status, "stdout": out, "stderr": err})

    def platform_verify_chain(self) -> Response | NotSupported:
        return self._respond("platform_verify_chain", {})

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        return self._respond("update_scope", {"scope": scope})

    def export_allowlist(self) -> Response | NotSupported:
        return self._respond("export_allowlist", {})

    def export_config(self) -> ExportedConfig | NotSupported:
        answer = self._call("export_config", {})
        if isinstance(answer, NotSupported):
            return answer
        status, out, _err = answer
        if status != 0:
            raise AdapterError(f"export_config: the program exited {status}, not a configuration")
        try:
            values = json.loads(out)
        except (UnicodeDecodeError, ValueError, RecursionError) as error:
            raise AdapterError("export_config: the standard output is not JSON") from error
        if not isinstance(values, dict):
            raise AdapterError("export_config: the standard output is not a JSON object")
        return ExportedConfig(values=values)

    def maps(self, operation: str) -> bool:
        """Say whether the config table has an entry for ``operation``."""
        return operation in self._operations

    def sweep(self) -> Response | NotSupported:
        return self._command("sweep", {})

    @by_config
    def pause(self) -> Response | NotSupported:
        return self._respond("pause", {})

    @by_config
    def resume(self) -> Response | NotSupported:
        return self._respond("resume", {})

    @by_config
    def pause_status(self) -> Response | NotSupported:
        answer = self._command("pause_status", {})
        if isinstance(answer, NotSupported):
            return answer
        try:
            parsed = json.loads(answer.body["stdout"])
        except (UnicodeDecodeError, ValueError, RecursionError):
            parsed = None
        word = parsed.get("status") if isinstance(parsed, dict) else None
        if not isinstance(word, str) or not word.strip():
            raise AdapterError("pause_status: the answer names no status")
        return Response(word, answer.body)


def _json_default(value: object) -> Any:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return list(value)
    raise TypeError(f"not JSON serializable: {type(value).__name__}")
