import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA_DIR', tmp_path)
    monkeypatch.setattr(main, 'BLOB_DIR', tmp_path / 'objects')
    monkeypatch.setattr(main, 'CHUNK_DIR', tmp_path / 'chunks')
    monkeypatch.setattr(main, 'DB_PATH', tmp_path / 'metadata.sqlite3')
    main.init_db()
    with TestClient(main.app) as test_client:
        yield test_client
