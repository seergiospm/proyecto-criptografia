"""Sesiones revocables: identificador en cookie y datos AES-GCM en SQLite."""

import hashlib
import json
import re
import secrets
import time
from flask import request
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

from database import get_web_session, save_web_session, revoke_web_session
from key_manager import encrypt_aes_gcm, decrypt_aes_gcm, generate_nonce


class ServerSession(CallbackDict, SessionMixin):
    def __init__(self, sid, expires_at, data=None, new=True):
        def on_update(session):
            session.modified = True

        super().__init__(data, on_update)
        self.sid = sid
        self.expires_at = expires_at
        self.new = new
        self.modified = False


class SQLiteSessionInterface(SessionInterface):
    def get_cookie_name(self, app):
        name = super().get_cookie_name(app)
        if app.config.get("DEMO_MODE", False):
            #Las cookies NO se separan por puerto: usamos nombres diferentes.
            #SERVER_PORT lo proporciona cada servidor, no una cabecera de proxy.
            return f"{name}_demo_{request.environ['SERVER_PORT']}"
        return name

    @staticmethod
    def _id_hash(sid):
        return hashlib.sha256(sid.encode("ascii")).digest()

    @staticmethod
    def _aad(id_hash, expires_at):
        return (
            b"qrypto-web-session-v1|"
            + id_hash
            + expires_at.to_bytes(8, "big")
        )

    def _new_session(self, app):
        lifetime = int(app.permanent_session_lifetime.total_seconds())
        return ServerSession(
            secrets.token_urlsafe(32),
            int(time.time()) + lifetime,
        )

    def open_session(self, app, request):
        sid = request.cookies.get(self.get_cookie_name(app))

        if not isinstance(sid, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", sid) is None:
            return self._new_session(app)

        id_hash = self._id_hash(sid)
        row = get_web_session(id_hash)
        now = int(time.time())

        if (
            row is None
            or row["revoked_at"] is not None
            or row["expires_at"] <= now
        ):
            return self._new_session(app)

        try:
            plaintext = decrypt_aes_gcm(
                app.config["SESSION_STORAGE_KEY"],
                row["nonce"],
                row["ciphertext"],
                self._aad(id_hash, row["expires_at"]),
            )
            data = json.loads(plaintext.decode("utf-8"))

            if not isinstance(data, dict):
                raise ValueError("Datos de sesion incorrectos")

        except (InvalidTag, ValueError, TypeError, OverflowError):
            #Tambien invalida cookies de ejecuciones anteriores: la clave
            #de almacenamiento es temporal y cambia al reiniciar.
            revoke_web_session(id_hash, now)
            return self._new_session(app)

        return ServerSession(sid, row["expires_at"], data, new=False)

    def regenerate(self, app, session):
        """Revoca el identificador anterior y lo rota al autenticar."""
        if not session.new:
            revoke_web_session(self._id_hash(session.sid), int(time.time()))

        replacement = self._new_session(app)
        session.sid = replacement.sid
        session.expires_at = replacement.expires_at
        session.new = True
        session.modified = True

    def save_session(self, app, session, response):
        name = self.get_cookie_name(app)
        response.vary.add("Cookie")
        now = int(time.time())
        id_hash = self._id_hash(session.sid)

        def delete_cookie():
            response.delete_cookie(
                name,
                path="/",
                secure=self.get_cookie_secure(app),
                httponly=True,
                samesite="Lax",
            )

        if not session:
            if not session.new:
                revoke_web_session(id_hash, now)
            if session.modified:
                delete_cookie()
            return

        if session.expires_at <= now:
            revoke_web_session(id_hash, now)
            delete_cookie()
            return

        if not session.modified and not session.new:
            return

        plaintext = json.dumps(
            dict(session), separators=(",", ":")
        ).encode("utf-8")
        nonce = generate_nonce()
        ciphertext = encrypt_aes_gcm(
            app.config["SESSION_STORAGE_KEY"],
            nonce,
            plaintext,
            self._aad(id_hash, session.expires_at),
        )

        if not save_web_session(
            id_hash, nonce, ciphertext, session.expires_at, now, session.new
        ):
            #Un logout o una rotacion concurrente no debe poder deshacerse.
            delete_cookie()
            return

        response.set_cookie(
            name,
            session.sid,
            expires=datetime.fromtimestamp(session.expires_at, timezone.utc),
            path="/",
            secure=self.get_cookie_secure(app),
            httponly=True,
            samesite="Lax",
        )
