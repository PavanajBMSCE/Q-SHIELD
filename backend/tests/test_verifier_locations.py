"""The verdict must be shown at the call that was changed, also among calls that look the same."""
import pytest

from comparison.remediation_verifier import verify

CALLS = 8
SOURCE = "require 'digest'\ndef total(r, k)\n  s = ''\n" + "".join(f"  s = Digest::SHA1.hexdigest(s + r.part{i % 2}(k))\n" for i in range(CALLS)) + "  s\nend\n"


@pytest.mark.parametrize("fixed", [{4}, {4, 6, 7}, {5, 11}, {9, 10, 11}, set(range(4, 12)), set()])
@pytest.mark.parametrize("shift", [0, 3])
def test_fixes_are_reported_at_their_own_line(fixed, shift):
    lines = SOURCE.splitlines(True)
    after = "".join(["# note\n"] * shift + [l.replace("SHA1", "SHA256") if n in fixed else l for n, l in enumerate(lines, 1)])
    r = verify({"a.rb": SOURCE}, {"a.rb": after})
    assert {o["before"]["line"] for o in r["operations"] if o["remediated"]} == fixed and not r["introduced"]
    assert all(o["after"]["line"] == o["before"]["line"] + shift for o in r["operations"])
