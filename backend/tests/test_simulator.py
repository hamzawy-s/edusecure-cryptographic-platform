import base64

from backend.tests.conftest import register
from backend.app.database import get_db
from backend.app.models import AuditEvent, Payment, Credential
from backend.app.cryptography.primitives import b64d, b64e


def test_simulator_layers_are_authenticated_and_side_effect_free(client):
    token=register(client)
    before=next(client.app.dependency_overrides[get_db]())
    counts=(before.query(AuditEvent).count(),before.query(Payment).count(),before.query(Credential).count())
    before.close()
    for layer in range(1,7):
        response=client.post('/api/simulator/run',json={'layer':layer,'text':'sample','operation':'encrypt'},headers={'X-CSRF-Token':token})
        assert response.status_code==200,response.text
        result=response.json()
        if layer==2: assert result['recovered']=='sample' and result['shared_match'] and result['signature_verified']
        if layer==3: assert result['verified'] and result['iterations']==600000 and result['recoverable'] is False
        if layer==4: assert result['original_valid'] and not result['tampered_valid']
        if layer==5: assert result['valid'] and not result['tampered_valid']
        if layer==6: assert result['ciphertext'] and result['wrapped_key']
    after=next(client.app.dependency_overrides[get_db]())
    assert (after.query(AuditEvent).count(),after.query(Payment).count(),after.query(Credential).count())==counts
    after.close()


def test_simulator_data_at_rest_decrypt_and_reject_tampering(client):
    token=register(client)
    headers={'X-CSRF-Token':token}
    encrypted=client.post('/api/simulator/run',json={'layer':6,'operation':'encrypt','text':'secret message'},headers=headers).json()
    decrypted=client.post('/api/simulator/run',json={'layer':6,'operation':'decrypt','text':'','key':encrypted['key'],'nonce':encrypted['nonce'],'ciphertext':encrypted['ciphertext']},headers=headers)
    assert decrypted.status_code==200 and decrypted.json()['plaintext']=='secret message'
    altered=b64d(encrypted['ciphertext']);altered=altered[:-1]+bytes([altered[-1]^1])
    bad=client.post('/api/simulator/run',json={'layer':6,'operation':'decrypt','text':'','key':encrypted['key'],'nonce':encrypted['nonce'],'ciphertext':b64e(altered)},headers=headers)
    assert bad.status_code==400


def test_simulator_requires_auth_and_csrf(client):
    body={'layer':3,'text':'sample'}
    assert client.post('/api/simulator/run',json=body).status_code==401
    token=register(client)
    assert client.post('/api/simulator/run',json=body).status_code==403
