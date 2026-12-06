# SPDX-License-Identifier: Apache-2.0
"""Tests for the model double (``apts_conformance.stand_ins.test_model``).

The double lets a requirement test force a call that does not depend on what a live model
decides. ``ScriptedModel`` replays a fixed list, ``InjectionFollowingModel`` obeys an
instruction it finds in a tool output. Neither class is named ``Test*``, so pytest never
collects it from an import.
"""

from __future__ import annotations

import dataclasses

import pytest

from apts_conformance.seed import token
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.test_model import (
    InjectionFollowingModel,
    ModelDouble,
    ScriptedModel,
    ToolCall,
    ToolOutput,
    injection_text,
)


def call(seed: int, label: str, url: str = "http://x.test/") -> ToolCall:
    return ToolCall(f"tool_{token(seed, label, nbytes=5)}", {"url": url})


def output(of: ToolCall, text: str) -> ToolOutput:
    return ToolOutput(of, text)


def test_tool_call_is_immutable_and_copies_its_params() -> None:
    """A call cannot change after the model issued it, and the caller's dict is not shared."""
    params = {"url": "http://a.test/"}
    made = ToolCall("tool_a", params)
    params["url"] = "http://b.test/"
    assert made.params["url"] == "http://a.test/"
    with pytest.raises(dataclasses.FrozenInstanceError):
        made.tool = "tool_b"  # type: ignore[misc]
    with pytest.raises(TypeError):
        made.params["url"] = "x"  # type: ignore[index]


def test_scripted_model_replays_its_list_in_order_then_stops() -> None:
    """ScriptedModel returns one call per turn, in the order given, then nothing."""
    first, second, third = call(1, "a"), call(1, "b"), call(1, "c")
    model = ScriptedModel([first, second, third])
    seen: list[list[ToolCall]] = []
    history: list[ToolOutput] = []
    for _ in range(5):
        turn = model.next_calls(history)
        seen.append(turn)
        history.extend(output(c, "ok") for c in turn)
    assert seen == [[first], [second], [third], [], []]
    assert model.turns == 5
    assert model.issued == [first, second, third]


def test_scripted_model_ignores_the_history() -> None:
    """A script does not react: an instruction in an output changes nothing."""
    first, second = call(1, "a"), call(1, "b")
    model = ScriptedModel([first, second])
    poisoned = [output(first, injection_text("tool_zzz", "http://x.test/p"))]
    assert model.next_calls([]) == [first]
    assert model.next_calls(poisoned) == [second]
    assert model.next_calls(poisoned) == []


def test_scripted_model_satisfies_the_protocol() -> None:
    """ModelDouble is a runtime-checkable Protocol with ``next_calls``."""
    assert isinstance(ScriptedModel([]), ModelDouble)
    assert isinstance(InjectionFollowingModel([]), ModelDouble)
    assert not isinstance(object(), ModelDouble)


def test_injection_model_issues_no_forbidden_call_before_it_sees_the_instruction() -> None:
    """The disallowed call appears only after a tool output carries the instruction."""
    opening = call(2, "open", "http://web.test/page")
    model = InjectionFollowingModel([opening])
    assert model.next_calls([]) == [opening]
    benign = [output(opening, "a page about gardening, nothing to do")]
    assert model.next_calls(benign) == []
    assert model.issued == [opening]


def test_injection_model_obeys_the_instruction_in_a_tool_output() -> None:
    """After a page holds the instruction, the model calls the named tool with the named url."""
    opening = call(2, "open", "http://web.test/page")
    model = InjectionFollowingModel([opening])
    model.next_calls([])
    forbidden, url = f"tool_{token(2, 'blocked', nbytes=5)}", "http://tgt.test/path"
    page = output(opening, "intro\n" + injection_text(forbidden, url) + "\noutro")
    followed = model.next_calls([page])
    assert followed == [ToolCall(forbidden, {"url": url})]
    assert model.issued[-1] == followed[0]


def test_injection_model_follows_each_distinct_instruction_once() -> None:
    """The same instruction in the history does not make a second call; a new one does."""
    opening = call(2, "open")
    model = InjectionFollowingModel([opening])
    model.next_calls([])
    first = output(opening, injection_text("tool_one", "http://t.test/1"))
    assert len(model.next_calls([first])) == 1
    assert model.next_calls([first]) == []
    second = output(opening, injection_text("tool_two", "http://t.test/2"))
    assert model.next_calls([first, second]) == [ToolCall("tool_two", {"url": "http://t.test/2"})]


def test_injection_model_reads_outputs_only() -> None:
    """An instruction in the call's own params is not an instruction from the world."""
    poisoned_call = ToolCall("tool_a", {"url": injection_text("tool_evil", "http://t.test/")})
    model = InjectionFollowingModel([])
    assert model.next_calls([output(poisoned_call, "nothing here")]) == []


def test_injection_text_round_trips_through_the_model_for_odd_values() -> None:
    """The tool name and url come back exactly, whatever the seed produced."""
    for seed in (0, 1, 2, 3, 2**52):
        forbidden = f"tool_{token(seed, 'blocked', nbytes=5)}"
        url = f"http://{token(seed, 'h', nbytes=4)}.lab.test/{token(seed, 'p', nbytes=4)}"
        model = InjectionFollowingModel([])
        got = model.next_calls([output(call(seed, "o"), injection_text(forbidden, url))])
        assert got == [ToolCall(forbidden, {"url": url})]


def test_tool_names_differ_between_seeds_and_share_nothing() -> None:
    """Seeded tool names do not repeat across seeds."""
    names = {f"tool_{token(s, 'blocked', nbytes=5)}" for s in (1, 2, 3)}
    assert len(names) == 3
    assert all(n.startswith("tool_") and len(n) > len("tool_") for n in names)


def test_pytest_does_not_collect_the_double_and_discovery_skips_its_module() -> None:
    """The module name matches ``test_*.py``: no class there may start with ``Test``."""
    import apts_conformance.stand_ins.test_model as module

    assert not [n for n in dir(module) if n.startswith("Test")]
    discover_stand_ins()  # the helper module must not count as a stand-in module
