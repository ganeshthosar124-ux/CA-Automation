"""Point the app at a throwaway folder BEFORE it is imported, so tests never touch real data."""
import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="caoffice-test-")
os.environ["CAOFFICE_DATA_DIR"] = os.path.join(_TMP, "data")
os.environ["CAOFFICE_KEY_FILE"] = os.path.join(_TMP, "secrets", "master.key")
os.environ["BACKUP_DIRS"] = os.path.join(_TMP, "backups")
os.environ["INBOX_DIR"] = os.path.join(_TMP, "Inbox")
os.environ["OLLAMA_URL"] = "http://127.0.0.1:9"     # nothing listens: AI calls fail fast

import pytest  # noqa: E402

from caoffice.security import audit_log as audit  # noqa: E402
from caoffice.security.vault import Vault  # noqa: E402


@pytest.fixture(scope="session")
def vault():
    v = Vault()
    audit.set_key(v.subkey("audit"))
    return v
