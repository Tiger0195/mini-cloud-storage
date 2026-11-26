from fastapi.testclient import TestClient

import main


def test_health(client: TestClient):
    assert client.get('/health').status_code == 200


def test_register_login_and_owner_isolation(tmp_path, monkeypatch):
    monkeypatch.setattr(main, 'DATA_DIR', tmp_path)
    monkeypatch.setattr(main, 'BLOB_DIR', tmp_path / 'objects')
    monkeypatch.setattr(main, 'CHUNK_DIR', tmp_path / 'chunks')
    monkeypatch.setattr(main, 'DB_PATH', tmp_path / 'metadata.sqlite3')
    main.init_db()
    with TestClient(main.app) as client:
        first = client.post('/api/auth/register', json={'email': 'first@example.com', 'password': 'Password123!'})
        second = client.post('/api/auth/register', json={'email': 'second@example.com', 'password': 'Password123!'})
        assert first.status_code == 201
        assert second.status_code == 201

        token = first.json()['access_token']
        headers = {'Authorization': f'Bearer {token}'}
        name = 'sample.txt'
        created = client.post('/api/uploads', headers=headers, json={'name': name, 'size': 11})
        upload_id = created.json()['upload_id']
        chunk = b'hello world'
        uploaded = client.put(f'/api/uploads/{upload_id}/chunks/0', headers=headers, content=chunk)
        assert uploaded.status_code == 200
        completed = client.post(f'/api/uploads/{upload_id}/complete', headers=headers)
        assert completed.status_code == 201
        file_id = completed.json()['file']['id']

        other = second.json()['access_token']
        isolated = client.get(f'/api/files/{file_id}/download', headers={'Authorization': f'Bearer {other}'})
        assert isolated.status_code == 404


def test_fixture():
    pass
