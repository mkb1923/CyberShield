# ruff: noqa: F811
import copy
import subprocess
import sys
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from app.audit_bundle import verify
from tests.test_tenancy_pg import PG, pg, world  # noqa: F401


@pytest.mark.skipif(not PG, reason="CS_PG_URL not set")
def test_signed_snapshot(world, tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    secret, pub, bundle = (tmp_path / x for x in ("private", "public", "snapshot"))
    secret.write_bytes(
        key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption())
    )
    pub.write_bytes(
        key.public_key().public_bytes(
            pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo
        )
    )
    monkeypatch.setenv("CS_AUDIT_SIGNING_KEY", str(secret))
    assert world["alice"].get("/api/audit/bundle").status_code == 403
    result = world["root"].get("/api/audit/bundle")
    assert result.status_code == 200
    bundle.write_bytes(result.content)
    data = result.json()
    cmd = [
        sys.executable,
        "-m",
        "app.audit_bundle",
        str(bundle),
        "--org",
        "1",
        "--public-key",
        str(pub),
    ]
    assert subprocess.run(cmd, capture_output=True).returncode == 0
    assert verify(data, key.public_key(), 1)["checked"] >= 3
    with pytest.raises(ValueError):
        verify(data, key.public_key(), 2)
    with pytest.raises(InvalidSignature):
        verify(data, Ed25519PrivateKey.generate().public_key(), 1)
    changed = copy.deepcopy(data)
    records = changed["payload"]["records"]
    records[1], records[2] = records[2], records[1]
    with pytest.raises(ValueError, match="reordering"):
        verify(changed, key.public_key(), 1)
    records.pop()
    with pytest.raises(ValueError, match="Missing"):
        verify(changed, key.public_key(), 1)
