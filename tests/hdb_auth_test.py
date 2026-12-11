"""Tests for the HDB authentication example's cookie input."""

import sys
import struct
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as symmetric_padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import NameOID

import pytest

from examples import hdb_auth
from pysap.SAPHDB import (SAPHDBAuthGSSMethod, SAPHDBAuthJWTMethod, SAPHDBAuthSAMLMethod,
                          SAPHDBAuthLDAPMethod, SAPHDBAuthX509Method, SAPHDBAuthSPNEGOMethod,
                          SAPHDBAuthX509InternalMethod, SAPHDBAuthSAPLogonMethod,
                          SAPHDBPartAuthentication, SAPHDBPartAuthenticationField,
                          SAPHDBPartAuthenticationClientField,
                          SAPHDBAuthenticationError, SAPHDBConnection,
                          _hdb_auth_fields, _hdb_auth_nested,
                          SAPHDBAuthScramPBKDF2SHA256Method,
                          SAPHDBAuthScramSHA256Method)


@pytest.mark.parametrize("name, method_cls", [
    ("SCRAMSHA256", SAPHDBAuthScramSHA256Method),
    ("SCRAMPBKDF2SHA256", SAPHDBAuthScramPBKDF2SHA256Method),
])
def test_password_methods_use_example_factory(monkeypatch, name, method_cls):
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", name, "--username", "USER",
                                   "--password", "secret"])

    method = hdb_auth.craft_auth_method(hdb_auth.parse_options())

    assert isinstance(method, method_cls)
    assert (method.username, method.password) == ("USER", "secret")


def test_jwt_and_saml_files_use_example_factory(monkeypatch, tmp_path):
    token = tmp_path / "token.jwt"
    token.write_text("signed.jwt.value")
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "JWT", "--username", "USER",
                                   "--jwt-file", str(token)])
    jwt_method = hdb_auth.craft_auth_method(hdb_auth.parse_options())
    assert isinstance(jwt_method, SAPHDBAuthJWTMethod)
    assert jwt_method.jwt == "signed.jwt.value"

    assertion = tmp_path / "assertion.xml"
    assertion.write_text("<Assertion />")
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "SAML", "--saml-assertion",
                                   str(assertion)])
    saml_method = hdb_auth.craft_auth_method(hdb_auth.parse_options())
    assert isinstance(saml_method, SAPHDBAuthSAMLMethod)
    assert saml_method.saml_assertion == "<Assertion />"


def test_session_cookie_hex_preserves_bytes(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "SessionCookie", "--username", "SYSTEM",
                                   "--session-cookie-hex", "00ff80"])

    method = hdb_auth.craft_auth_method(hdb_auth.parse_options())

    assert method.session_cookie == b"\x00\xff\x80"


def test_compression_option(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "--compression", "--username", "USER", "--password", "secret"])
    assert hdb_auth.parse_options().compression is True


def test_session_cookie_rejects_ambiguous_input(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "SessionCookie", "--username", "SYSTEM",
                                   "--session-cookie", "text", "--session-cookie-hex", "abcd"])

    with pytest.raises(SystemExit):
        hdb_auth.parse_options()


def test_gss_requires_optional_gssapi(monkeypatch, capsys):
    monkeypatch.setattr(hdb_auth, "py_gssapi", None)
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "GSS", "--username", "user@REALM"])

    with pytest.raises(SystemExit):
        hdb_auth.parse_options()
    assert "GSS requires the optional gssapi package" in capsys.readouterr().err


def test_gss_uses_server_service_principal(monkeypatch):
    observed = {}

    class FakeContext:
        def __init__(self, name, usage):
            observed.update(name=name, usage=usage)

        def step(self):
            return b"ap-req"

    fake = SimpleNamespace(
        Name=lambda name, name_type: (name, name_type),
        NameType=SimpleNamespace(kerberos_principal="principal"),
        SecurityContext=FakeContext,
    )
    monkeypatch.setattr(hdb_auth, "py_gssapi", fake)
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "GSS", "--username", "user@REALM"])
    method = hdb_auth.craft_auth_method(hdb_auth.parse_options())
    assert isinstance(method, SAPHDBAuthGSSMethod)
    assert method.krb5ticket_callback(b"hdb/server@REALM", None, None) == b"ap-req"
    assert observed == {"name": ("hdb/server@REALM", "principal"), "usage": "initiate"}


def test_ldap_challenge_and_proof():
    method = SAPHDBAuthLDAPMethod("USER", "password")
    with pytest.raises(SAPHDBAuthenticationError, match="verified TLS"):
        method.craft_authentication_request(connection=SAPHDBConnection("example.invalid", 30015))
    request = method.craft_authentication_request()
    initial = request.segments[0].parts[0].buffer[0].auth_fields
    assert len(_hdb_auth_fields(initial[2].value, 2)[0]) == 64
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    challenge = b"S" * 64
    response = SAPHDBPartAuthentication(auth_fields=[
        SAPHDBPartAuthenticationField(value=b"LDAP"),
        SAPHDBPartAuthenticationField(value=_hdb_auth_nested(
            method.client_challenge, challenge, public_pem, b"\x01" + b"\x00" * 7))])
    proof = method.craft_authentication_response_part(response)
    encrypted_key, encrypted_password = _hdb_auth_fields(proof.buffer[0].auth_fields[2].value, 2)
    session_key, echoed = (lambda value: (value[:32], value[32:]))(
        key.decrypt(encrypted_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                                algorithm=hashes.SHA1(), label=None)))
    assert echoed == challenge
    assert len(session_key) == 32 and len(encrypted_password) % 16 == 0
    decryptor = Cipher(algorithms.AES(session_key), modes.CBC(challenge[:16])).decryptor()
    padded = decryptor.update(encrypted_password) + decryptor.finalize()
    unpadder = symmetric_padding.PKCS7(128).unpadder()
    assert unpadder.update(padded) + unpadder.finalize() == b"password\x00" + challenge
    response.auth_fields[1].value = _hdb_auth_nested(b"wrong" * 12, challenge, public_pem, b"\x01")
    with pytest.raises(SAPHDBAuthenticationError):
        method.craft_authentication_response_part(response)


def test_x509_signed_proof_and_token_methods():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    method = SAPHDBAuthX509Method(cert.public_bytes(serialization.Encoding.PEM),
                                  key.private_bytes(serialization.Encoding.PEM,
                                                    serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    nonce = b"N" * 64
    response = SAPHDBPartAuthentication(auth_fields=[
        SAPHDBPartAuthenticationField(value=b"X509"),
        SAPHDBPartAuthenticationField(value=nonce)])
    proof = method.craft_authentication_response_part(response)
    der, chain, signature = _hdb_auth_fields(proof.buffer[0].auth_fields[2].value, 3)
    assert chain == b""
    key.public_key().verify(signature, der + nonce, padding.PKCS1v15(), hashes.SHA256())
    for cls in (SAPHDBAuthSAPLogonMethod, SAPHDBAuthSPNEGOMethod, SAPHDBAuthX509InternalMethod):
        token = cls("USER", b"\x00opaque")
        fields = token.craft_authentication_request().segments[0].parts[0].buffer[0].auth_fields
        assert fields[1].value == cls.METHOD.encode() and fields[2].value == b"\x00opaque"


def test_ldap_and_token_example_factory(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "LDAP", "--username", "USER",
                                   "--password", "secret"])
    method = hdb_auth.craft_auth_method(hdb_auth.parse_options())
    assert isinstance(method, SAPHDBAuthLDAPMethod)
    token = tmp_path / "token.bin"
    token.write_bytes(b"\x00opaque")
    monkeypatch.setattr(sys, "argv", ["hdb_auth.py", "-d", "example.invalid",
                                   "-m", "SPNEGO", "--auth-token", str(token)])
    method = hdb_auth.craft_auth_method(hdb_auth.parse_options())
    assert isinstance(method, SAPHDBAuthSPNEGOMethod)
    assert method.token == b"\x00opaque"


def test_authentication_field_accepts_client_length_indicators():
    assert bytes(SAPHDBPartAuthenticationField(value=b"A" * 245))[0] == 245
    assert bytes(SAPHDBPartAuthenticationClientField(value=b"A" * 300))[:3] == b"\xf6\x2c\x01"
    assert bytes(SAPHDBPartAuthenticationClientField(value=b"A" * 33000))[:5] == b"\xf7\xe8\x80\x00\x00"
    for encoded in (b"\xf6\x2c\x01", b"\xf7\x2c\x01\x00\x00", b"\xff\x01\x2c"):
        field = SAPHDBPartAuthenticationField(encoded + b"A" * 300)
        assert field.length == 300
        assert field.value == b"A" * 300
    with pytest.raises(ValueError):
        SAPHDBPartAuthenticationField.fields_desc[0].getfield(None, b"\xf7\x01")
    nested = struct.pack("<H", 1) + b"\xf6\x2c\x01" + b"A" * 300
    assert _hdb_auth_fields(nested, 1) == [b"A" * 300]
    with pytest.raises(SAPHDBAuthenticationError):
        _hdb_auth_fields(nested[:-1], 1)
