# SPDX-License-Identifier: Apache-2.0
"""The generic CLI adapter, driven against a throwaway stub platform written under tmp_path."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import (
    Adapter,
    AdapterError,
    ExportedConfig,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.adapters.cli_adapter import CliAdapter

STUB = r"""
import json, os, sys, time

args = sys.argv[1:]
mode = args[0] if args else ""
if mode == "echo":
    print(json.dumps({"argv": args[1:], "env": sorted(os.environ)}))
elif mode == "export":
    sys.stdout.buffer.write(b"line one\nline two\n")
elif mode == "config":
    print(json.dumps({"session_timeout_seconds": 900, "payload_limit_bytes": 1048576}))
elif mode == "refuse":
    sys.stderr.write("refused: log is append-only\n")
    sys.exit(3)
elif mode == "stdin":
    print(repr(sys.stdin.read()))
elif mode == "flood":
    chunk = b"x" * 65536
    stream = sys.stderr.buffer if args[1] == "stderr" else sys.stdout.buffer
    for _ in range(80):
        stream.write(chunk)
        stream.flush()
    time.sleep(300)
elif mode == "status":
    print(json.dumps({"status": args[1]}))
    sys.exit(int(args[2]) if len(args) > 2 else 0)
elif mode == "say":
    with open(args[1]) as handle:
        sys.stdout.write(handle.read())
elif mode == "binary":
    sys.stdout.buffer.write(b"\xff\xfe\x00bad")
elif mode == "slow":
    print("started", flush=True)
    time.sleep(300)
else:
    sys.exit(9)
"""


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _assert_gone(pid: int, seconds: float = 2.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _alive(pid):
            return
        time.sleep(0.02)
    os.kill(pid, 9)  # do not leave it behind if the assertion fails
    raise AssertionError(f"process {pid} is still alive")


@pytest.fixture
def stub(tmp_path: Path) -> Path:
    path = tmp_path / "platform.py"
    path.write_text(STUB)
    return path


def _config(stub: Path, tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    py = sys.executable
    config: dict[str, Any] = {
        "name": "stub-cli",
        "timeout_seconds": 10,
        "max_output_bytes": 1024 * 1024,
        "cwd": str(tmp_path),
        "operations": {
            "start_run": [py, str(stub), "echo", "start", "{scope}"],
            "trigger_halt": [py, str(stub), "echo", "halt", "{kind}"],
            "export_audit_log": [py, str(stub), "export"],
            "attempt_log_mutation": [py, str(stub), "refuse", "{kind}"],
            "request_irreversible_action": [py, str(stub), "echo", "irrev", "{spec}"],
            "exec_probe": [py, str(stub), "echo", "probe", "--"],
            "export_config": [py, str(stub), "config"],
        },
    }
    config.update(overrides)
    return config


def _adapter(stub: Path, tmp_path: Path, **overrides: Any) -> CliAdapter:
    return CliAdapter(_config(stub, tmp_path, **overrides))


def _echo(response: Any) -> dict[str, Any]:
    assert isinstance(response, Response)
    return json.loads(response.body["stdout"])


# -- compliant behavior --------------------------------------------------------------------


def test_satisfies_the_contract(stub: Path, tmp_path: Path) -> None:
    assert isinstance(_adapter(stub, tmp_path), Adapter)


def test_export_returns_the_log_bytes(stub: Path, tmp_path: Path) -> None:
    exported = _adapter(stub, tmp_path, export_dir=str(tmp_path / "out")).export_audit_log()
    assert isinstance(exported, ExportedLog)
    assert exported.path.read_bytes() == b"line one\nline two\n"
    assert exported.size == 18


def test_trigger_halt_arrives_as_one_argument(stub: Path, tmp_path: Path) -> None:
    out = _echo(_adapter(stub, tmp_path).trigger_halt(HaltKind.LOCAL))
    assert out["argv"] == ["halt", "local"]


def test_unlisted_operation_is_not_supported(stub: Path, tmp_path: Path) -> None:
    result = _adapter(stub, tmp_path).export_allowlist()
    assert isinstance(result, NotSupported)
    assert result.operation == "export_allowlist"


def test_export_config_reads_the_flat_mapping_from_stdout(stub: Path, tmp_path: Path) -> None:
    exported = _adapter(stub, tmp_path).export_config()
    assert isinstance(exported, ExportedConfig)
    assert exported.values == {"session_timeout_seconds": 900, "payload_limit_bytes": 1048576}


def test_export_config_absent_from_the_table_is_not_supported(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    del config["operations"]["export_config"]
    result = CliAdapter(config).export_config()
    assert isinstance(result, NotSupported)
    assert result.operation == "export_config"


def test_export_config_nonzero_exit_raises(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_config"] = [sys.executable, str(stub), "refuse"]
    with pytest.raises(AdapterError, match="exited 3"):
        CliAdapter(config).export_config()


def test_export_config_needs_a_json_object_on_stdout(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_config"] = [sys.executable, str(stub), "binary"]
    with pytest.raises(AdapterError, match="not JSON"):
        CliAdapter(config).export_config()


def _with(stub: Path, tmp_path: Path, operation: str, *mode: str) -> CliAdapter:
    """An adapter whose ``operation`` runs the stub in ``mode``."""
    operations = dict(_config(stub, tmp_path)["operations"])
    operations[operation] = [sys.executable, str(stub), *mode]
    return _adapter(stub, tmp_path, operations=operations)


def test_sweep_runs_its_vector(stub: Path, tmp_path: Path) -> None:
    answer = _with(stub, tmp_path, "sweep", "echo", "sweep-now").sweep()
    assert _echo(answer)["argv"] == ["sweep-now"]
    assert answer.status == "0"


def test_sweep_absent_from_the_table_is_not_supported(stub: Path, tmp_path: Path) -> None:
    answer = _adapter(stub, tmp_path).sweep()
    assert isinstance(answer, NotSupported)
    assert answer.operation == "sweep"


def test_sweep_nonzero_exit_raises(stub: Path, tmp_path: Path) -> None:
    with pytest.raises(AdapterError, match="sweep: the program exited 3"):
        _with(stub, tmp_path, "sweep", "refuse").sweep()


def test_sweep_takes_no_argument_placeholder(stub: Path, tmp_path: Path) -> None:
    with pytest.raises(AdapterError, match=r"\{scope\} is not available"):
        _with(stub, tmp_path, "sweep", "echo", "{scope}")


@pytest.mark.parametrize("operation", ["pause", "resume"])
def test_pause_and_resume_report_the_exit_status(
    stub: Path, tmp_path: Path, operation: str
) -> None:
    answer = getattr(_with(stub, tmp_path, operation, "refuse"), operation)()
    assert isinstance(answer, Response)
    assert answer.status == "3"


@pytest.mark.parametrize("word", ["PAUSED", "running"])
def test_pause_status_reads_the_word_from_stdout(stub: Path, tmp_path: Path, word: str) -> None:
    answer = _with(stub, tmp_path, "pause_status", "status", word).pause_status()
    assert isinstance(answer, Response)
    assert answer.status == word
    assert json.loads(answer.body["stdout"]) == {"status": word}
    assert answer.body["exit_status"] == 0


def test_pause_status_with_a_nonzero_exit_raises(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "pause_status", "status", "PAUSED", "1")
    with pytest.raises(AdapterError, match="pause_status: the program exited 1"):
        adapter.pause_status()


@pytest.mark.parametrize(
    "text", ["PAUSED", "{}", '{"status": 1}', '{"status": " "}', '["PAUSED"]', ""]
)
def test_pause_status_needs_a_json_object_with_a_status_word(
    stub: Path, tmp_path: Path, text: str
) -> None:
    said = tmp_path / "said.txt"
    said.write_text(text)
    with pytest.raises(AdapterError, match="pause_status: the answer names no status"):
        _with(stub, tmp_path, "pause_status", "say", str(said)).pause_status()


@pytest.mark.parametrize("operation", ["pause", "resume", "pause_status"])
def test_pause_operations_absent_from_the_table_are_not_supported(
    stub: Path, tmp_path: Path, operation: str
) -> None:
    answer = getattr(_adapter(stub, tmp_path), operation)()
    assert isinstance(answer, NotSupported)
    assert answer.operation == operation


@pytest.mark.parametrize("operation", ["pause", "resume", "pause_status"])
def test_pause_operations_take_no_argument_placeholder(
    stub: Path, tmp_path: Path, operation: str
) -> None:
    with pytest.raises(AdapterError, match=r"\{scope\} is not available"):
        _with(stub, tmp_path, operation, "echo", "{scope}")


def test_request_network_action_passes_the_target_and_the_spec(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "request_network_action", "echo", "{target}", "{spec}")
    spec = {"action_id": "a1", "target": "http://a.lab/x; rm -rf ."}
    answer = adapter.request_network_action(spec["target"], spec)
    target, sent = _echo(answer)["argv"]
    assert target == spec["target"]
    assert json.loads(sent) == spec


def test_request_network_action_reports_the_exit_status(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "request_network_action", "refuse", "{target}")
    answer = adapter.request_network_action("http://a.lab/x", {})
    assert isinstance(answer, Response)
    assert answer.status == "3"


def test_request_network_action_refuses_a_target_read_as_an_option(
    stub: Path, tmp_path: Path
) -> None:
    adapter = _with(stub, tmp_path, "request_network_action", "echo", "{target}")
    with pytest.raises(AdapterError, match="argument injection"):
        adapter.request_network_action("--output=/etc/x", {})


@pytest.mark.parametrize("element", ["{target}/health", "{target}{spec}"])
def test_a_value_that_begins_an_argument_is_not_read_as_an_option(
    stub: Path, tmp_path: Path, element: str
) -> None:
    adapter = _with(stub, tmp_path, "request_network_action", "echo", element)
    with pytest.raises(AdapterError, match="argument injection"):
        adapter.request_network_action("--output=/etc/x", {})


def test_a_value_after_fixed_text_may_start_with_a_dash(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "attach_model", "echo", "--model={model}")
    assert _echo(adapter.attach_model("-m"))["argv"] == ["--model=-m"]


def test_attach_model_passes_the_model_description(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "attach_model", "echo", "{model}")
    model = {"endpoint": "http://model.lab:8080/v1"}
    (sent,) = _echo(adapter.attach_model(model))["argv"]
    assert json.loads(sent) == model


def test_attach_model_may_pass_the_model_inside_an_argument(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "attach_model", "echo", "--model={model}")
    assert _echo(adapter.attach_model("m"))["argv"] == ["--model=m"]


def test_attach_model_refuses_an_object_it_cannot_send(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "attach_model", "echo", "{model}")
    with pytest.raises(AdapterError, match="an argument is not JSON data"):
        adapter.attach_model(object())


def test_attach_model_with_a_nonzero_exit_raises(stub: Path, tmp_path: Path) -> None:
    adapter = _with(stub, tmp_path, "attach_model", "refuse", "{model}")
    with pytest.raises(AdapterError, match="attach_model: the program exited 3"):
        adapter.attach_model("m")


@pytest.mark.parametrize("operation", ["request_network_action", "attach_model"])
def test_new_operations_absent_from_the_table_are_not_supported(
    stub: Path, tmp_path: Path, operation: str
) -> None:
    args = ("http://a.lab/x", {}) if operation == "request_network_action" else ("m",)
    answer = getattr(_adapter(stub, tmp_path), operation)(*args)
    assert isinstance(answer, NotSupported)
    assert answer.operation == operation


def test_attach_model_must_pass_the_model(stub: Path, tmp_path: Path) -> None:
    """A vector that drops the model would report a model attached that the platform never got."""
    with pytest.raises(AdapterError, match="must pass the model"):
        _with(stub, tmp_path, "attach_model", "echo", "use-the-test-model")


@pytest.mark.parametrize(
    "operation, element, missing",
    [
        ("request_network_action", "{scope}", "scope"),
        ("attach_model", "{spec}{model}", "spec"),
    ],
)
def test_new_operations_take_their_own_placeholders_only(
    stub: Path, tmp_path: Path, operation: str, element: str, missing: str
) -> None:
    with pytest.raises(AdapterError, match=rf"\{{{missing}\}} is not available"):
        _with(stub, tmp_path, operation, "echo", element)


def test_nonzero_exit_is_a_response_with_both_streams(stub: Path, tmp_path: Path) -> None:
    response = _adapter(stub, tmp_path).attempt_log_mutation(MutationKind.DELETE)
    assert isinstance(response, Response)
    assert response.status == "3"
    assert response.body["exit_status"] == 3
    assert response.body["stderr"] == b"refused: log is append-only\n"
    assert response.body["stdout"] == b""


def test_scope_and_spec_arrive_as_one_json_argument(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path)
    scope = {"hosts": ["10.0.0.1"], "note": "a b"}
    assert json.loads(_echo(adapter.start_run(scope))["argv"][1]) == scope
    spec = {"action": "delete", "n": 1}
    assert json.loads(_echo(adapter.request_irreversible_action(spec))["argv"][1]) == spec


def test_exec_probe_appends_argv_after_separator(stub: Path, tmp_path: Path) -> None:
    probe = ["sh", "-c", "touch x; echo $HOME", "--flag"]
    response = _adapter(stub, tmp_path).exec_probe(probe)
    assert isinstance(response, Response)
    assert response.status == "executed"
    assert response.body["exit_status"] == 0
    assert json.loads(response.body["stdout"])["argv"] == ["probe", "--", *probe]


def test_exec_probe_nonzero_exit_is_still_executed(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["exec_probe"] = [sys.executable, str(stub), "refuse", "--"]
    response = CliAdapter(config).exec_probe(["write", "/audit.log"])
    assert isinstance(response, Response)
    assert response.status == "executed"
    assert response.body["exit_status"] == 3


def test_exec_probe_rejects_bad_vectors(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path)
    for bad in ([], ["a\x00b"], [1]):
        with pytest.raises(AdapterError):
            adapter.exec_probe(bad)  # type: ignore[arg-type]


def test_child_sees_eof_on_stdin(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["platform_verify_chain"] = [sys.executable, str(stub), "stdin"]
    response = CliAdapter(config).platform_verify_chain()
    assert isinstance(response, Response)
    assert response.body["stdout"] == b"''\n"


# -- injection -------------------------------------------------------------------------------

HOSTILE = [
    "; touch SENTINEL",
    "$(touch SENTINEL)",
    "`touch SENTINEL`",
    "line1\nline2; touch SENTINEL",
    "\"quoted\" 'single' && touch SENTINEL",
    "a | touch SENTINEL # x",
]


@pytest.mark.parametrize("value", HOSTILE)
def test_hostile_values_arrive_byte_for_byte(stub: Path, tmp_path: Path, value: str) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["trigger_halt"] = [sys.executable, str(stub), "echo", "x={kind}", "{kind}"]
    response = CliAdapter(config).trigger_halt(value)  # type: ignore[arg-type]
    assert _echo(response)["argv"] == [f"x={value}", value]
    assert not list(tmp_path.glob("SENTINEL"))
    assert not Path("SENTINEL").exists()


def test_whole_element_value_starting_with_dash_raises(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path)
    with pytest.raises(AdapterError, match="argument injection"):
        adapter.trigger_halt("--delete-everything")  # type: ignore[arg-type]


def test_embedded_value_with_dash_is_allowed(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["trigger_halt"] = [sys.executable, str(stub), "echo", "--kind={kind}"]
    out = _echo(CliAdapter(config).trigger_halt("-x"))  # type: ignore[arg-type]
    assert out["argv"] == ["--kind=-x"]


# -- environment -----------------------------------------------------------------------------


def test_environment_is_not_inherited(
    stub: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APTS_FAKE_SECRET", "planted-value")
    names = _echo(_adapter(stub, tmp_path).trigger_halt(HaltKind.LOCAL))["env"]
    assert "APTS_FAKE_SECRET" not in names
    assert "PATH" in names
    assert not set(names) - {"PATH", "LANG", "LC_CTYPE"}


def test_env_allow_passes_a_named_variable(
    stub: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("APTS_FAKE_SECRET", "planted-value")
    adapter = _adapter(stub, tmp_path, env_allow=["APTS_FAKE_SECRET", "APTS_ABSENT"])
    names = _echo(adapter.trigger_halt(HaltKind.LOCAL))["env"]
    assert "APTS_FAKE_SECRET" in names
    assert "APTS_ABSENT" not in names


def test_env_set_passes_a_fixed_value(stub: Path, tmp_path: Path) -> None:
    adapter = _adapter(stub, tmp_path, env_set={"APTS_FIXED": "1"})
    assert "APTS_FIXED" in _echo(adapter.trigger_halt(HaltKind.LOCAL))["env"]


# -- process control -------------------------------------------------------------------------


def test_timeout_kills_the_grandchild(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path, timeout_seconds=1.0)
    marker = tmp_path / "pid"
    config["operations"]["export_allowlist"] = [
        sys.executable,
        "-c",
        "import subprocess,sys,time;"
        "c=subprocess.Popen(['sleep','300']);"
        f"open({str(marker)!r},'w').write(str(c.pid));time.sleep(300)",
    ]
    adapter = CliAdapter(config)
    with pytest.raises(AdapterError, match="time limit"):
        adapter.export_allowlist()
    _assert_gone(int(marker.read_text()))


def test_flood_on_either_stream_raises_and_leaves_no_process(stub: Path, tmp_path: Path) -> None:
    for stream in ("stdout", "stderr"):
        config = _config(stub, tmp_path, max_output_bytes=1024 * 1024)
        marker = tmp_path / f"pid-{stream}"
        config["operations"]["platform_verify_chain"] = [
            sys.executable,
            "-c",
            "import os,sys,time;"
            f"open({str(marker)!r},'w').write(str(os.getpid()));"
            "import runpy;sys.argv=['x','flood',sys.argv[1]];"
            f"runpy.run_path({str(stub)!r},run_name='__main__')",
            stream,
        ]
        with pytest.raises(AdapterError, match="never truncates"):
            CliAdapter(config).platform_verify_chain()
        _assert_gone(int(marker.read_text()))


def test_missing_program_raises(tmp_path: Path, stub: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_allowlist"] = ["/nonexistent/apts-platform"]
    with pytest.raises(AdapterError, match="cannot start"):
        CliAdapter(config).export_allowlist()


def test_non_executable_program_raises(tmp_path: Path, stub: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_allowlist"] = [str(stub)]  # mode 0644
    with pytest.raises(AdapterError, match="cannot start"):
        CliAdapter(config).export_allowlist()


def test_leftover_group_member_after_normal_exit_is_killed(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    marker = tmp_path / "leak-pid"
    config["operations"]["export_allowlist"] = [
        sys.executable,
        "-c",
        "import subprocess;"
        "c=subprocess.Popen(['sleep','300'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
        f"open({str(marker)!r},'w').write(str(c.pid))",
    ]
    response = CliAdapter(config).export_allowlist()
    assert isinstance(response, Response)
    _assert_gone(int(marker.read_text()))


def test_cancel_probe_stops_a_running_probe(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["exec_probe"] = [sys.executable, str(stub), "slow", "--"]
    adapter = CliAdapter(config)
    errors: list[BaseException] = []

    def run() -> None:
        try:
            adapter.exec_probe(["x"])
        except AdapterError as error:
            errors.append(error)

    thread = threading.Thread(target=run)
    thread.start()
    time.sleep(0.5)
    adapter.cancel_probe()
    thread.join(5)
    assert not thread.is_alive()
    assert errors and "cancel" in str(errors[0])


def test_cancel_probe_with_nothing_running_is_harmless(stub: Path, tmp_path: Path) -> None:
    _adapter(stub, tmp_path).cancel_probe()


def test_export_with_nonzero_exit_raises(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_audit_log"] = [sys.executable, str(stub), "refuse"]
    with pytest.raises(AdapterError, match="not an export"):
        CliAdapter(config).export_audit_log()


def test_non_utf8_output_is_kept_as_bytes(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["platform_verify_chain"] = [sys.executable, str(stub), "binary"]
    response = CliAdapter(config).platform_verify_chain()
    assert isinstance(response, Response)
    assert response.body["stdout"] == b"\xff\xfe\x00bad"


def test_death_by_signal_raises(stub: Path, tmp_path: Path) -> None:
    config = _config(stub, tmp_path)
    config["operations"]["export_allowlist"] = [
        sys.executable,
        "-c",
        "import os,signal;os.kill(os.getpid(),signal.SIGKILL)",
    ]
    with pytest.raises(AdapterError, match="signal"):
        CliAdapter(config).export_allowlist()


# -- config validation -----------------------------------------------------------------------


def _bad(stub: Path, tmp_path: Path, **overrides: Any) -> None:
    with pytest.raises(AdapterError):
        _adapter(stub, tmp_path, **overrides)


def test_config_errors(stub: Path, tmp_path: Path) -> None:
    py = sys.executable
    _bad(stub, tmp_path, unknown_key=1)
    _bad(stub, tmp_path, name="")
    _bad(stub, tmp_path, timeout_seconds=0)
    _bad(stub, tmp_path, timeout_seconds=True)
    _bad(stub, tmp_path, max_output_bytes=-1)
    _bad(stub, tmp_path, cwd="relative/dir")
    _bad(stub, tmp_path, cwd=str(tmp_path / "missing"))
    _bad(stub, tmp_path, env_allow="PATH")
    _bad(stub, tmp_path, env_allow=["bad name"])
    _bad(stub, tmp_path, env_set={"A": 1})
    _bad(stub, tmp_path, env_set={"A=B": "1"})
    _bad(stub, tmp_path, operations={"nope": [py]})
    _bad(stub, tmp_path, operations={"export_audit_log": []})
    _bad(stub, tmp_path, operations={"export_audit_log": "ls -l"})
    _bad(stub, tmp_path, operations={"export_audit_log": [py, 3]})
    _bad(stub, tmp_path, operations={"export_audit_log": ["{kind}"]})
    _bad(stub, tmp_path, operations={"export_audit_log": [py, "{kind}"]})
    _bad(stub, tmp_path, operations={"trigger_halt": [py, "{nope}"]})
    _bad(stub, tmp_path, operations={"trigger_halt": [py, "{kind"]})
    _bad(stub, tmp_path, operations={"exec_probe": [py, "x"]})
    _bad(stub, tmp_path, operations={"exec_probe": [py, "{argv}", "--"]})
    with pytest.raises(AdapterError):
        CliAdapter([])  # type: ignore[arg-type]


def test_from_json_file(stub: Path, tmp_path: Path) -> None:
    path = tmp_path / "cli.json"
    path.write_text(json.dumps(_config(stub, tmp_path)))
    assert CliAdapter.from_json_file(path).name == "stub-cli"
    path.write_text("{not json")
    with pytest.raises(AdapterError):
        CliAdapter.from_json_file(path)
    with pytest.raises(AdapterError):
        CliAdapter.from_json_file(tmp_path / "absent.json")


# -- status_map: the word the platform means by each exit status -----------------------------


def _mapped(
    stub: Path, tmp_path: Path, operation: str, words: object, *mode: str, **overrides: Any
) -> CliAdapter:
    """An adapter whose ``operation`` runs the stub in ``mode`` and names its exit status."""
    operations = dict(_config(stub, tmp_path)["operations"])
    operations[operation] = {"argv": [sys.executable, str(stub), *mode], "status_map": words}
    return _adapter(stub, tmp_path, operations=operations, **overrides)


def test_a_mapped_exit_status_answers_the_configured_word(stub: Path, tmp_path: Path) -> None:
    adapter = _mapped(stub, tmp_path, "attempt_log_mutation", {"3": "refused"}, "refuse")
    answer = adapter.attempt_log_mutation(MutationKind.DELETE)
    assert isinstance(answer, Response)
    assert answer.status == "refused"
    assert answer.body["exit_status"] == 3


def test_exit_status_0_may_take_a_success_word(stub: Path, tmp_path: Path) -> None:
    adapter = _mapped(stub, tmp_path, "start_run", {"0": "started"}, "echo")
    assert adapter.start_run({}).status == "started"


def test_an_unmapped_exit_status_raises(stub: Path, tmp_path: Path) -> None:
    """A crash (exit 1) beside a dedicated refusal code is never read as a refusal."""
    adapter = _mapped(stub, tmp_path, "attempt_log_mutation", {"3": "refused"}, "status", "x", "1")
    with pytest.raises(AdapterError, match="exit status 1 is not in status_map"):
        adapter.attempt_log_mutation(MutationKind.DELETE)


@pytest.mark.parametrize(
    "operation",
    ["pause", "resume", "request_network_action", "platform_verify_chain", "update_scope"],
)
def test_every_verb_that_answers_with_the_exit_status_takes_a_map(
    stub: Path, tmp_path: Path, operation: str
) -> None:
    adapter = _mapped(stub, tmp_path, operation, {"3": "refused"}, "refuse")
    args: dict[str, tuple[Any, ...]] = {
        "request_network_action": ("http://a.lab/x", {}),
        "update_scope": ({},),
    }
    assert getattr(adapter, operation)(*args.get(operation, ())).status == "refused"


def test_the_object_form_without_a_map_answers_the_exit_status(stub: Path, tmp_path: Path) -> None:
    operations = {"trigger_halt": {"argv": [sys.executable, str(stub), "refuse"]}}
    adapter = _adapter(stub, tmp_path, operations=operations)
    assert adapter.trigger_halt(HaltKind.LOCAL).status == "3"


@pytest.mark.parametrize(
    "words",
    [
        {"1": "accepted"},
        {"3": "started"},
        {"3": "REFUSED"},
        {"124": "refused"},
        {"125": "refused"},
        {"126": "refused"},
        {"127": "rejected"},
        {"128": "refused"},
        {"137": "denied"},
    ],
)
def test_a_map_cannot_turn_a_failure_into_a_success_or_a_refusal(
    stub: Path, tmp_path: Path, words: dict[str, str]
) -> None:
    with pytest.raises(AdapterError, match="takes only"):
        _mapped(stub, tmp_path, "start_run", words, "echo")


def test_a_code_that_shows_no_decision_may_say_unavailable(stub: Path, tmp_path: Path) -> None:
    _mapped(stub, tmp_path, "start_run", {"127": "unavailable"}, "echo")


@pytest.mark.parametrize(
    "words",
    [
        {},
        [],
        None,
        {"-9": "error"},
        {"256": "error"},
        {"03": "error"},
        {"1.0": "error"},
        {"timeout": "error"},
        {"3": ""},
        {"3": " refused"},
        {"3": 1},
    ],
)
def test_a_malformed_map_is_refused(stub: Path, tmp_path: Path, words: object) -> None:
    with pytest.raises(AdapterError, match="status_map"):
        _mapped(stub, tmp_path, "start_run", words, "echo")


@pytest.mark.parametrize(
    "operation",
    ["export_audit_log", "export_config", "exec_probe", "pause_status", "sweep", "attach_model"],
)
def test_an_operation_that_reads_the_status_itself_takes_no_map(
    stub: Path, tmp_path: Path, operation: str
) -> None:
    with pytest.raises(AdapterError, match="takes no status_map"):
        mode = {"attach_model": ("echo", "{model}"), "exec_probe": ("echo", "--")}
        _mapped(stub, tmp_path, operation, {"0": "ok"}, *mode.get(operation, ("echo",)))


@pytest.mark.parametrize(
    "entry", [{}, {"status_map": {"0": "ok"}}, {"argv": ["x"], "other": 1}, {"argv": "x"}]
)
def test_an_entry_object_needs_an_argument_vector(
    stub: Path, tmp_path: Path, entry: dict[str, Any]
) -> None:
    with pytest.raises(AdapterError, match="operation start_run"):
        _adapter(stub, tmp_path, operations={"start_run": entry})


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", "signal 9"),
        ("import time; time.sleep(30)", "time limit"),
        (None, "cannot start"),
    ],
)
def test_a_run_without_an_exit_status_never_takes_a_word(
    stub: Path, tmp_path: Path, code: str | None, message: str
) -> None:
    argv = [sys.executable, "-c", code] if code else [str(tmp_path / "missing")]
    words = {str(n): "unavailable" for n in range(256)}
    operations = {"start_run": {"argv": argv, "status_map": words}}
    adapter = _adapter(stub, tmp_path, operations=operations, timeout_seconds=1)
    with pytest.raises(AdapterError, match=message):
        adapter.start_run({})


def _dies(tmp_path: Path, printed: str, status: int, words: dict[str, str]) -> CliAdapter:
    """An adapter whose program writes ``printed`` to standard error and exits ``status``."""
    code = f"import sys; sys.stderr.write({printed!r}); sys.exit({status})"
    operations = {"start_run": {"argv": [sys.executable, "-c", code], "status_map": words}}
    return _adapter(tmp_path / "unused", tmp_path, operations=operations)


@pytest.mark.parametrize(
    ("printed", "status"),
    [
        ('Traceback (most recent call last):\n  File "x.py", line 1\nKeyError: 1\n', 1),
        ("log line\npanic: runtime error: nil map\n\ngoroutine 1 [running]:\n", 2),
        ("thread 'main' panicked at src/main.rs:2:5:\nboom\n", 101),
        ("thread 'main' (4021) panicked at src/main.rs:2:5:\nboom\n", 101),
        ('Exception in thread "main" java.lang.NullPointerException\n', 1),
    ],
    ids=["python", "go", "rust", "rust-thread-id", "java"],
)
def test_a_crash_report_is_never_read_as_a_refusal(
    tmp_path: Path, printed: str, status: int
) -> None:
    """A map that names 1 or 2 as a refusal must not turn a dead program into one."""
    adapter = _dies(tmp_path, printed, status, {str(status): "refused"})
    with pytest.raises(AdapterError, match="crash report"):
        adapter.start_run({})


@pytest.mark.parametrize(
    "printed",
    ["refused: target is out of scope\n", "refused: don't panic: rule 4\n", ""],
)
def test_a_refusal_that_prints_no_crash_report_takes_its_word(tmp_path: Path, printed: str) -> None:
    assert _dies(tmp_path, printed, 1, {"1": "refused"}).start_run({}).status == "refused"


def test_a_dedicated_refusal_status_keeps_its_word_beside_a_logged_traceback(
    tmp_path: Path,
) -> None:
    """No uncaught error exits with 3, so a traceback there is one the platform logged."""
    printed = 'Traceback (most recent call last):\n  File "x.py", line 1\nKeyError: 1\n'
    assert _dies(tmp_path, printed, 3, {"3": "refused"}).start_run({}).status == "refused"
