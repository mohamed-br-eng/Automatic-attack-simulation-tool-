import pytest
from core import Context
from plugins.web import SQLi, same_origin

def test_scope_rejects_external():
    with pytest.raises(PermissionError): Context(authorized=True).check('https://example.com/')

def test_authorization_required():
    with pytest.raises(PermissionError): Context().check('http://127.0.0.1:8008/')

def test_origin():
    assert same_origin('http://127.0.0.1:8008/a','http://127.0.0.1:8008/b')
    assert not same_origin('http://127.0.0.1:8008/a','http://127.0.0.1:8009/b')

def test_sql_signature():
    assert SQLi.ERRORS.search('PostgreSQL ERROR')
    assert not SQLi.ERRORS.search('Normal response')
