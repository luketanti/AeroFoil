"""Keep download-manager tests away from the real app/data directory.

The manager persists its queue to app/data/downloads_state.json. Without this,
tests wrote that file and later tests (or later runs) loaded whatever an earlier
test left behind. Importing this module points the state files at a per-run
folder under the repository's .tmp/ directory.
"""
import atexit
import os
import shutil
import tempfile

import app.downloads.manager as _manager

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP_ROOT = os.path.join(_REPO_ROOT, ".tmp")
os.makedirs(_TMP_ROOT, exist_ok=True)
STATE_DIR = tempfile.mkdtemp(prefix="download-state-", dir=_TMP_ROOT)
atexit.register(shutil.rmtree, STATE_DIR, True)

_manager._DOWNLOADS_STATE_FILE = os.path.join(STATE_DIR, "downloads_state.json")
_manager._DOWNLOADS_CONTENT_INDEX_FILE = os.path.join(STATE_DIR, "downloads_content.index.sqlite3")
