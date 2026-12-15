"""Point the app at a throwaway folder BEFORE it is imported, so tests never touch real data."""
import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="caoffice-test-")
os.environ["CAOFFICE_DATA_DIR"] = os.path.join(_TMP, "data")
os.environ["CAOFFICE_KEY_FILE"] = os.path.join(_TMP, "secrets", "master.key")
os.environ["BACKUP_DIRS"] = os.path.join(_TMP, "backups")
os.environ["INBOX_DIR"] = os.path.join(_TMP, "Inbox")
os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"     # nothing listens: AI calls fail fast
os.environ["HTTPS"] = "0"                          # TestClient speaks plain http

import pytest  # noqa: E402

from caoffice.security.vault import open_vault  # noqa: E402


@pytest.fixture(scope="session")
def vault():
    return open_vault()
