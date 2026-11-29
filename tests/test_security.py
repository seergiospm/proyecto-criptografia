"""Pruebas exigidas por la practica, sin BD ni claves privadas reales."""

import hashlib
import sqlite3
import time
import unittest
from secrets import token_hex
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature, InvalidTag

import database
import main
from auth import verify_password
from crypto_protocol import sign_message, verify_signature
from key_manager import (
    generate_aes_key,
    generate_nonce,
    generate_rsa_private_key,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
)
from qr_services import (
    create_qr_request,
    validate_qr_request,
    consume_qr_request,
)
from qr_utils import build_aad, hash_token
from server_sessions import ServerSession


BASE_URL = "http://localhost"
REAL_CONNECT = sqlite3.connect


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signing_key = generate_rsa_private_key()

    def setUp(self):
        uri = f"file:qr_test_{token_hex(8)}?mode=memory&cache=shared"
        self.keeper = REAL_CONNECT(uri, uri=True)
        self.connection_patch = patch.object(
            database.sqlite3,
            "connect",
            lambda *args, **kwargs: REAL_CONNECT(uri, uri=True),
        )
        self.connection_patch.start()
        self.addCleanup(self.keeper.close)
        self.addCleanup(self.connection_patch.stop)
        main.app.config.update(
            TESTING=True,
            SESSION_STORAGE_KEY=generate_aes_key(),
        )
        main.aes_key = generate_aes_key()
        main.signing_private_key = self.signing_key
        main.signing_public_key = self.signing_key.public_key()
        database.init_db()
        database.create_user("alice", "test-only-password-123")
        self.client = main.app.test_client()

    def session_data(self, client):
        with client.session_transaction(base_url=BASE_URL) as session:
            return dict(session)

    def login(self, client):
        client.get("/login", base_url=BASE_URL)
        csrf = self.session_data(client)["csrf"]
        response = client.post(
            "/login",
            base_url=BASE_URL,
            data={
                "username": "alice",
                "password": "test-only-password-123",
                "csrf": csrf,
            },
        )
        self.assertEqual(response.status_code, 302)
        client.get("/dashboard", base_url=BASE_URL)

    def start_qr(self, client):
        client.get("/", base_url=BASE_URL)
        csrf = self.session_data(client)["csrf"]
        response = client.post(
            "/qr/start", base_url=BASE_URL, data={"csrf": csrf}
        )
        self.assertEqual(response.status_code, 302)
        return self.session_data(client)

    def test_ataque_csrf_host_y_origen_remoto_rechazados(self):
        """Comprueba CSRF, Host inválido y acceso desde una IP remota."""
        self.assertEqual(
            self.client.get("/", base_url=BASE_URL).status_code, 200
        )
        self.assertEqual(
            self.client.get("/", base_url="http://attacker.invalid").status_code,
            400,
        )
        self.assertEqual(
            self.client.get(
                "/", base_url=BASE_URL,
                environ_overrides={"REMOTE_ADDR": "192.0.2.1"},
            ).status_code,
            403,
        )
        self.client.get("/login", base_url=BASE_URL)
        self.assertEqual(
            self.client.post("/login", base_url=BASE_URL, data={}).status_code,
            403,
        )

    def test_cookie_opaca_y_datos_de_sesion_cifrados(self):
        """Comprueba que la cookie no contiene los datos de sesión en claro."""
        response = self.client.get("/", base_url=BASE_URL)
        header = response.headers["Set-Cookie"]
        for flag in ("HttpOnly", "SameSite=Lax", "Path=/"):
            self.assertIn(flag, header)
        self.assertNotIn("; Secure", header)
        self.assertNotIn("Domain=", header)
        cookie = self.client.get_cookie(main.app.config["SESSION_COOKIE_NAME"])
        self.assertRegex(cookie.value, r"^[A-Za-z0-9_-]{43}$")
        id_hash = hashlib.sha256(cookie.value.encode("ascii")).digest()
        row = database.get_web_session(id_hash)
        csrf = self.session_data(self.client)["csrf"]
        self.assertNotIn(csrf.encode(), row["ciphertext"])

    def test_rotacion_logout_y_reutilizacion_de_cookie_revocada(self):
        """Comprueba que cerrar sesión revoca la cookie copiada anteriormente."""
        self.client.get("/login", base_url=BASE_URL)
        name = main.app.config["SESSION_COOKIE_NAME"]
        old_id = self.client.get_cookie(name).value
        self.login(self.client)
        new_id = self.client.get_cookie(name).value
        self.assertNotEqual(old_id, new_id)
        old_row = database.get_web_session(hashlib.sha256(old_id.encode()).digest())
        self.assertIsNotNone(old_row["revoked_at"])

        data = self.session_data(self.client)
        id_hash = hashlib.sha256(new_id.encode()).digest()
        row = database.get_web_session(id_hash)
        stale = ServerSession(new_id, row["expires_at"], data, new=False)
        stale["late_update"] = True
        response = self.client.post(
            "/logout", base_url=BASE_URL, data={"csrf": data["csrf"]}
        )
        self.assertEqual(response.status_code, 302)
        main.app.session_interface.save_session(
            main.app, stale, main.app.response_class()
        )
        self.assertIsNotNone(database.get_web_session(id_hash)["revoked_at"])

        #Una cookie copiada antes del logout tampoco restaura la sesion.
        thief = main.app.test_client()
        thief.set_cookie(name, new_id, domain="localhost")
        self.assertEqual(
            thief.get("/dashboard", base_url=BASE_URL).status_code, 302
        )

    def test_ataque_sesion_manipulada_o_caducada_rechazada(self):
        """Comprueba el rechazo de datos de sesión alterados o caducados."""
        self.login(self.client)
        name = main.app.config["SESSION_COOKIE_NAME"]
        sid = self.client.get_cookie(name).value
        id_hash = hashlib.sha256(sid.encode()).digest()
        row = database.get_web_session(id_hash)
        changed = bytearray(row["ciphertext"])
        changed[0] ^= 1
        self.keeper.execute(
            "UPDATE web_sessions SET ciphertext = ? WHERE id_hash = ?",
            (bytes(changed), id_hash),
        )
        self.keeper.commit()
        self.assertEqual(
            self.client.get("/dashboard", base_url=BASE_URL).status_code, 302
        )
        self.login(self.client)
        with patch("server_sessions.time.time", return_value=time.time() + 1801):
            self.assertEqual(
                self.client.get("/dashboard", base_url=BASE_URL).status_code, 302
            )

    def test_flujo_qr_valido_y_consumo_unico(self):
        """Comprueba autorización válida y rechazo de una segunda consumición."""
        self.login(self.client)
        browser_b = main.app.test_client()
        data = self.start_qr(browser_b)

        self.assertEqual(
            browser_b.get("/qr/image", base_url=BASE_URL).status_code, 200
        )
        token = data["qr_token"]
        approval = "/approve/" + token
        self.assertEqual(
            self.client.get(approval, base_url=BASE_URL).status_code, 200
        )
        csrf = self.session_data(self.client)["csrf"]
        self.assertEqual(
            self.client.post(
                approval, base_url=BASE_URL, data={"csrf": csrf}
            ).status_code,
            200,
        )
        self.assertIsNone(consume_qr_request(
            main.aes_key, main.signing_public_key, token, "0" * 64
        ))
        self.assertEqual(
            browser_b.post(
                "/qr/consume", base_url=BASE_URL, data={"csrf": data["csrf"]}
            ).status_code,
            302,
        )
        self.assertEqual(self.session_data(browser_b)["username"], "alice")
        self.assertEqual(self.session_data(self.client)["username"], "alice")
        self.assertIsNone(consume_qr_request(
            main.aes_key, main.signing_public_key, token, data["browser_secret"]
        ))

    def test_demo_dos_pestanas_mantienen_sesiones_independientes(self):
        """Comprueba que los puertos de demo no comparten la sesión."""
        manual_url = "http://localhost:5000"
        qr_url = "http://localhost:5001"
        name = main.app.config["SESSION_COOKIE_NAME"]

        #Un solo cliente y un solo almacén de cookies simulan dos pestañas
        #del MISMO navegador. Cambiar de puerto por si solo no las aislaria.
        with patch.dict(main.app.config, {
            "DEMO_MODE": True,
            "DEMO_MANUAL_PORT": 5000,
        }):
            self.client.get("/", base_url=qr_url)
            with self.client.session_transaction(base_url=qr_url) as session:
                qr_csrf = session["csrf"]
            self.assertEqual(self.client.post(
                "/qr/start", base_url=qr_url, data={"csrf": qr_csrf}
            ).status_code, 302)
            with self.client.session_transaction(base_url=qr_url) as session:
                token = session["qr_token"]

            self.client.get("/login", base_url=manual_url)
            with self.client.session_transaction(base_url=manual_url) as session:
                manual_csrf = session["csrf"]
            self.assertNotEqual(qr_csrf, manual_csrf)
            self.assertEqual(self.client.post(
                "/login",
                base_url=manual_url,
                data={
                    "username": "alice",
                    "password": "test-only-password-123",
                    "csrf": manual_csrf,
                },
            ).status_code, 302)
            self.assertNotEqual(
                self.client.get_cookie(f"{name}_demo_5000").value,
                self.client.get_cookie(f"{name}_demo_5001").value,
            )

            #El login manual no autentica B ni aprueba su solicitud.
            self.assertEqual(
                self.client.get("/dashboard", base_url=qr_url).status_code, 302
            )
            waiting = self.client.get("/qr/wait", base_url=qr_url)
            self.assertIn(b"Esperando autorizacion", waiting.data)
            approval_url = f"http://127.0.0.1:5000/approve/{token}"
            self.assertIn(approval_url.encode(), waiting.data)
            with patch("main.generate_qr_image", return_value=b"png") as image:
                self.assertEqual(
                    self.client.get("/qr/image", base_url=qr_url).status_code, 200
                )
                image.assert_called_once_with(approval_url)
            self.assertEqual(self.client.post(
                "/qr/consume", base_url=qr_url, data={"csrf": qr_csrf}
            ).status_code, 409)

            #A autoriza explicitamente; B debe consumir despues.
            self.client.get(f"/approve/{token}", base_url=manual_url)
            with self.client.session_transaction(base_url=manual_url) as session:
                manual_csrf = session["csrf"]
            self.assertEqual(self.client.post(
                f"/approve/{token}",
                base_url=manual_url,
                data={"csrf": manual_csrf},
            ).status_code, 200)
            self.assertEqual(
                self.client.get("/dashboard", base_url=qr_url).status_code, 302
            )
            self.assertEqual(self.client.post(
                "/qr/consume", base_url=qr_url, data={"csrf": qr_csrf}
            ).status_code, 302)
            self.assertEqual(
                self.client.get("/dashboard", base_url=qr_url).status_code, 200
            )

            #Salir en A tampoco cierra B.
            self.assertEqual(self.client.post(
                "/logout", base_url=manual_url, data={"csrf": manual_csrf}
            ).status_code, 302)
            self.assertEqual(
                self.client.get("/dashboard", base_url=qr_url).status_code, 200
            )

    def test_ataque_solicitud_qr_caducada_o_ciphertext_alterado(self):
        """Comprueba el rechazo de solicitudes QR caducadas o manipuladas."""
        expired_time = time.time() - 121
        with patch("qr_services.time.time", return_value=expired_time):
            expired = create_qr_request(main.aes_key)
        self.assertFalse(validate_qr_request(main.aes_key, expired))
        request = create_qr_request(main.aes_key)
        changed = bytearray(request["request_ciphertext"])
        changed[0] ^= 1
        request["request_ciphertext"] = bytes(changed)
        self.assertFalse(validate_qr_request(main.aes_key, request))

    def test_ataque_tag_gcm_alterado_rechazado(self):
        """Comprueba que modificar el tag de autenticación invalida el descifrado."""
        key = generate_aes_key()
        nonce = generate_nonce()
        ciphertext = encrypt_aes_gcm(key, nonce, b"mensaje de prueba", b"contexto")
        changed = bytearray(ciphertext)
        changed[-1] ^= 1

        with self.assertRaises(InvalidTag):
            decrypt_aes_gcm(key, nonce, bytes(changed), b"contexto")

    def test_ataque_aad_modificado_rechazado(self):
        """Comprueba que cambiar el contexto autenticado invalida la solicitud."""
        request = create_qr_request(main.aes_key)
        request["expires_at"] += 1
        self.assertFalse(validate_qr_request(main.aes_key, request))

    def test_ataque_reutilizacion_de_nonce_detectada(self):
        """Comprueba que el generador evita repetir un nonce ya usado."""
        import key_manager

        previous_nonce = generate_nonce()
        replacement_nonce = b"\x00" * 12
        while replacement_nonce in key_manager.used_nonces:
            replacement_nonce = bytes(
                (replacement_nonce[0] + 1,) + replacement_nonce[1:]
            )

        with patch(
            "key_manager.os.urandom",
            side_effect=[previous_nonce, replacement_nonce],
        ):
            self.assertEqual(generate_nonce(), replacement_nonce)

    def test_ataque_firma_de_justificante_alterada_rechazada(self):
        """Comprueba que una firma inválida impide completar el login QR."""
        self.login(self.client)
        browser_b = main.app.test_client()
        data = self.start_qr(browser_b)
        token = data["qr_token"]
        approval_url = "/approve/" + token

        self.assertEqual(self.client.get(
            approval_url, base_url=BASE_URL
        ).status_code, 200)
        csrf_a = self.session_data(self.client)["csrf"]
        self.assertEqual(self.client.post(
            approval_url, base_url=BASE_URL, data={"csrf": csrf_a}
        ).status_code, 200)

        request = database.get_qr_request(hash_token(token))
        receipt_aad = build_aad(
            "receipt",
            request["token_hash"],
            request["browser_secret_hash"],
            request["expires_at"],
        )
        package = decrypt_aes_gcm(
            main.aes_key,
            request["receipt_nonce"],
            request["receipt_ciphertext"],
            receipt_aad,
        )
        message_length = int.from_bytes(package[:4], "big")
        signature_offset = 4 + message_length
        altered_package = bytearray(package)
        altered_package[signature_offset] ^= 1

        replacement_nonce = generate_nonce()
        altered_ciphertext = encrypt_aes_gcm(
            main.aes_key,
            replacement_nonce,
            bytes(altered_package),
            receipt_aad,
        )
        self.keeper.execute(
            """
            UPDATE qr_requests
            SET receipt_nonce = ?, receipt_ciphertext = ?
            WHERE token_hash = ?
            """,
            (replacement_nonce, altered_ciphertext, request["token_hash"]),
        )
        self.keeper.commit()

        response = browser_b.post(
            "/qr/consume",
            base_url=BASE_URL,
            data={"csrf": data["csrf"]},
        )
        self.assertEqual(response.status_code, 409)
        self.assertNotIn("username", self.session_data(browser_b))

    def test_credencial_incorrecta_y_clave_aes_incorrecta_rechazadas(self):
        """Comprueba rechazo de contraseña errónea y clave de descifrado ajena."""
        user = database.get_user("alice")
        self.assertFalse(verify_password("wrong-password", user[2], user[3], user[4]))
        key = generate_aes_key()
        nonce = generate_nonce()
        ciphertext = encrypt_aes_gcm(key, nonce, b"test", b"context")
        with self.assertRaises(InvalidTag):
            decrypt_aes_gcm(generate_aes_key(), nonce, ciphertext, b"context")

    def test_firma_alterada_rechazada_por_verificador(self):
        """Comprueba que una firma RSA-PSS modificada no verifica."""
        message = b"relevant-approval"
        signature = bytearray(sign_message(self.signing_key, message))
        signature[0] ^= 1
        with self.assertRaises(InvalidSignature):
            verify_signature(
                self.signing_key.public_key(), message, bytes(signature)
            )


if __name__ == "__main__":
    unittest.main()
