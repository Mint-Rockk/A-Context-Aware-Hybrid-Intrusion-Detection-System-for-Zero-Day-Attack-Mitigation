from fastapi.testclient import TestClient

from app.config import settings
from app.main import app

client = TestClient(app)


def test_login_success_returns_bearer_token():
    res = client.post(
        '/auth/login',
        json={'username': settings.default_admin_user, 'password': settings.default_admin_password},
    )
    assert res.status_code == 200
    data = res.json()
    assert 'access_token' in data
    assert data['token_type'] == 'bearer'
    assert data['role'] in {'admin', 'analyst', 'viewer'}


def test_login_rejects_invalid_password():
    res = client.post('/auth/login', json={'username': settings.default_admin_user, 'password': 'wrong'})
    assert res.status_code == 401
