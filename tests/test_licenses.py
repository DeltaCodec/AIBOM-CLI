"""Tests for license normalisation and allowlist evaluation."""
import pytest

from aibom.compliance.licenses import DEFAULT_ALLOWLIST, _is_allowed, _normalize, check_licenses
from aibom.scanner.deps import Dependency


@pytest.mark.parametrize("raw,spdx,allowed", [
    ("GPL-3.0-only AND BSD-3-Clause", "GPL-3.0-only AND BSD-3-Clause", False),
    ("GPL-3.0-only OR MIT", "GPL-3.0-only OR MIT", True),
    ("MIT OR Apache-2.0", "MIT OR Apache-2.0", True),
    ("MIT AND (GPL-2.0-only OR ISC)", "MIT AND (GPL-2.0-only OR ISC)", True),
    ("(MIT OR ISC) AND GPL-2.0-only", "(MIT OR ISC) AND GPL-2.0-only", False),
    ("MIT OR ISC AND GPL-2.0-only", "MIT OR ISC AND GPL-2.0-only", True),
    ("Apache-2.0 WITH LLVM-exception", "Apache-2.0 WITH LLVM-exception", True),
    ("BSD-2-Clause", "BSD-2-Clause", True),
    ("LGPL-2.1-or-later", "LGPL-2.1-or-later", True),
    ("AGPL-3.0-or-later", "AGPL-3.0-or-later", False),
    ("Apache License, Version 2.0", "Apache-2.0", True),
    ("The MIT License (MIT)", "MIT", True),
    ("3-Clause BSD License", "BSD-3-Clause", True),
    ("BSD License and GPLv3", "BSD License and GPLv3", False),
    ("GNU General Public License v3 (GPLv3)", "GPL-3.0", False),
    ("BSD-3", "BSD-3-Clause", True),
    ("Expat license", "MIT", True), ("MIT-0", "MIT-0", True),
    ("Proprietary", "Proprietary", False),
    ("MIT AND", "MIT", True),
])
def test_normalize_and_allow(raw, spdx, allowed):
    assert _normalize(raw) == spdx
    assert _is_allowed(spdx, DEFAULT_ALLOWLIST) is allowed


def test_local_metadata_uses_distribution_name():
    """PyYAML is imported as `yaml`; its license must still be found offline."""
    result = check_licenses([Dependency("PyYAML", "6.0")], use_pypi=False)[0]
    assert result.spdx_id == "MIT" and result.allowed


def test_license_stated_in_the_lock_file_is_used():
    ok, elsewhere = check_licenses([Dependency("npm:a", "1.0.0", "ISC"),
                                    Dependency("npm:b", "1.0.0", "SEE LICENSE IN LICENSE.md")], use_pypi=False)
    assert ok.allowed and ok.source == "lock file"
    assert elsewhere.spdx_id is None and not elsewhere.allowed
