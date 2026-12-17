"""Mach-O NX: what the header flags mean on each architecture.

Compiling for macOS produces `MH_PIE` and nothing else, yet the analyzer used to
require MH_NO_HEAP_EXECUTION and so reported "NX/DEP disabled" (HIGH) for every real
64-bit Mach-O. That flag only matters for 32-bit i386, whose heap is executable by
default; 64-bit images always have a non-executable heap, and a non-executable stack
unless MH_ALLOW_STACK_EXECUTION is set.
"""
from __future__ import annotations

import lief
import pytest

from re_audit import report as report_mod
from re_audit.analyzers import binary
from tests.fixtures.macho_builder import (
    CPU_TYPE_ARM64,
    CPU_TYPE_X86_64,
    MH_ALLOW_STACK_EXECUTION,
    MH_NO_HEAP_EXECUTION,
    MH_PIE,
    build_macho,
)

FLAGS = lief.MachO.Header.FLAGS


def _nx(tmp_path, **kw):
    path = tmp_path / "t.macho"
    path.write_bytes(build_macho(**kw))
    return binary.analyze(str(path)).mitigations.nx


def _rules(tmp_path, **kw):
    path = tmp_path / "r.macho"
    path.write_bytes(build_macho(**kw))
    return {f["rule"] for f in report_mod.audit_file(str(path))["findings"]}


@pytest.mark.parametrize("cputype", [CPU_TYPE_X86_64, CPU_TYPE_ARM64], ids=["x86_64", "arm64"])
def test_a_64bit_macho_with_only_the_pie_flag_has_nx(tmp_path, cputype):
    assert _nx(tmp_path, flags=MH_PIE, cputype=cputype) is True
    assert "binary/nx-disabled" not in _rules(tmp_path, flags=MH_PIE, cputype=cputype)


def test_the_i386_only_heap_flag_changes_nothing_for_64bit(tmp_path):
    assert _nx(tmp_path, flags=MH_PIE | MH_NO_HEAP_EXECUTION) is True


@pytest.mark.parametrize("cputype", [CPU_TYPE_X86_64, CPU_TYPE_ARM64], ids=["x86_64", "arm64"])
def test_allow_stack_execution_disables_nx(tmp_path, cputype):
    flags = MH_PIE | MH_ALLOW_STACK_EXECUTION
    assert _nx(tmp_path, flags=flags, cputype=cputype) is False
    assert "binary/nx-disabled" in _rules(tmp_path, flags=flags, cputype=cputype)


class _Header:
    """Just enough of lief.MachO.Header for _macho_nx: a 32-bit image cannot be built here."""

    def __init__(self, cpu_type, *set_flags):
        self.cpu_type = cpu_type
        self._set = set(set_flags)

    def has(self, flag):
        return flag in self._set


def _macho_nx(cpu_type, *set_flags):
    return binary._macho_nx(type("B", (), {"header": _Header(cpu_type, *set_flags)})())


def test_i386_needs_the_no_heap_execution_flag():
    x86 = lief.MachO.Header.CPU_TYPE.X86
    assert _macho_nx(x86) is False
    assert _macho_nx(x86, FLAGS.NO_HEAP_EXECUTION) is True
    assert _macho_nx(x86, FLAGS.NO_HEAP_EXECUTION, FLAGS.ALLOW_STACK_EXECUTION) is False


def test_32bit_arm_is_not_judged_by_the_i386_flag():
    assert _macho_nx(lief.MachO.Header.CPU_TYPE.ARM) is True
