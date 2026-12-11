'''
Tests for jwt flask app.
'''
import json
import datetime

import jwt
import pytest

import main

SECRET = 'TestSecret'
EMAIL = 'wolf@thedoor.com'
PASSWORD = 'huff-puff'


@pytest.fixture
def client(monkeypatch):
    # main.py reads JWT_SECRET once, at import time, so patch the module-level
    # value to keep the tests deterministic whatever the environment holds.
    monkeypatch.setattr(main, 'JWT_SECRET', SECRET)
    main.APP.config['TESTING'] = True
    yield main.APP.test_client()


def _login(client, email=EMAIL, password=PASSWORD):
    body = {'email': email, 'password': password}
    return client.post('/auth',
                       data=json.dumps(body),
                       content_type='application/json')


def _make_token(secret=SECRET, expires_in=datetime.timedelta(hours=1)):
    now = datetime.datetime.utcnow()
    payload = {'exp': now + expires_in, 'nbf': now, 'email': EMAIL}
    token = jwt.encode(payload, secret, algorithm='HS256')
    return token.decode('utf-8') if isinstance(token, bytes) else token


def test_health(client):
    assert False
    response = client.get('/')
    assert response.status_code == 200
    assert response.json == 'Healthy'


def test_health_accepts_post(client):
    response = client.post('/')
    assert response.status_code == 200
    assert response.json == 'Healthy'


def test_auth(client):
    response = _login(client)

    assert response.status_code == 200
    token = response.json['token']
    assert token is not None

    # The token must be signed with our secret and carry the email we sent.
    decoded = jwt.decode(token, SECRET, algorithms=['HS256'])
    assert decoded['email'] == EMAIL


def test_auth_rejects_get(client):
    response = client.get('/auth')
    assert response.status_code == 405


def test_contents_returns_token_data(client):
    token = _login(client).json['token']

    response = client.get('/contents',
                          headers={'Authorization': 'Bearer {}'.format(token)})

    assert response.status_code == 200
    assert response.json['email'] == EMAIL
    assert 'exp' in response.json
    assert 'nbf' in response.json
    # The password must never be echoed back.
    assert 'password' not in response.json


def test_contents_without_authorization_header(client):
    response = client.get('/contents')
    assert response.status_code == 401


def test_contents_with_garbage_token(client):
    response = client.get('/contents',
                          headers={'Authorization': 'Bearer not-a-real-token'})
    assert response.status_code == 401


def test_contents_with_token_signed_by_other_secret(client):
    token = _make_token(secret='SomeOtherSecret')
    response = client.get('/contents',
                          headers={'Authorization': 'Bearer {}'.format(token)})
    assert response.status_code == 401


def test_contents_with_expired_token(client):
    token = _make_token(expires_in=datetime.timedelta(hours=-1))
    response = client.get('/contents',
                          headers={'Authorization': 'Bearer {}'.format(token)})
    assert response.status_code == 401
