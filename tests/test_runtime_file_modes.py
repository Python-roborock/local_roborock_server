import os

import pytest

from roborock_local_server.security import restrict_runtime_file_modes


@pytest.mark.skipif(os.name == "nt", reason="POSIX umask only")
def test_restrict_runtime_file_modes_sets_umask():
    old = os.umask(0o022)
    try:
        restrict_runtime_file_modes()
        # os.umask returns the previous value: assert the restrictive one is in effect.
        assert os.umask(0o077) == 0o077
    finally:
        os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX umask only")
def test_default_mode_writes_become_private(tmp_path):
    # runtime_credentials._save_locked, protocol_auth._persist_session_records_locked
    # and the jsonl handlers all create files with the process-default mode, so the
    # umask is the one control that covers every writer.
    restrict_runtime_file_modes()
    target = tmp_path / "runtime_credentials.json"
    target.write_text("{}\n", encoding="utf-8")  # Path.write_text, as the stores use
    assert target.stat().st_mode & 0o777 == 0o600
