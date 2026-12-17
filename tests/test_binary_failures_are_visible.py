"""A check that cannot be made leaves a note, never silence.

`stripped` once came back None for every real ELF because the analyzer asked LIEF for an
attribute that does not exist and a bare `except: pass` hid the AttributeError. Real files
do not reach those handlers, so a stand-in whose every attribute is missing does.
"""
from __future__ import annotations

from re_audit.analyzers import binary


class _NothingReadable:
    def __getattr__(self, name):
        raise AttributeError(name)


def test_elf_checks_that_fail_say_so_and_stay_unknown():
    rep = binary._analyze_elf(_NothingReadable())
    assert (rep.nx, rep.pie_or_aslr, rep.stack_canary, rep.stripped) == (None, None, None, None)
    for note in ("could not read dynamic symbols", "could not tell whether symbols are stripped"):
        assert note in rep.notes, rep.notes


def test_macho_header_flags_that_cannot_be_read_say_so_for_both_checks():
    rep = binary._analyze_macho(_NothingReadable())
    assert (rep.pie_or_aslr, rep.nx) == (None, None)
    assert rep.notes.count("could not read the header flags") == 2, rep.notes
