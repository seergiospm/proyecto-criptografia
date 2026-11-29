# Se ha usado IA para ayudar a escribir este código.
# libreria para laa base de datos local
import sqlite3

# importamos las funciones criptograficas de auth
from auth import hash_password, verify_password, ITERATIONS

# nombre de la base de datos
DB_NAME = "qrypto.db"


def init_db():

    # conecta la base de datos, y si no existe la crea
    connection = sqlite3.connect(DB_NAME)

    # cursor se usa para poder ejecutar instrucciones en SQL
    cursor = connection.cursor()

    # creamos la base de datos (si esta no existe)
    cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations INTEGER NOT NULL
            )
        """)

    # creamos la tabla de solicitudes QR (si no existe)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS qr_requests (
            token_hash BLOB PRIMARY KEY NOT NULL,
            browser_secret_hash BLOB NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,

            status TEXT NOT NULL DEFAULT 'pending'
                CHECK(status IN ('pending', 'approved', 'consumed')),

            request_nonce BLOB NOT NULL,
            request_ciphertext BLOB NOT NULL,

            receipt_nonce BLOB,
            receipt_ciphertext BLOB
        )
        """)

    # La cookie solo contiene un identificador; los datos quedan cifrados aqui.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS web_sessions (
            id_hash BLOB PRIMARY KEY NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER
        )
    """)

    # confirmamos los cambios y cerramos
    connection.commit()
    connection.close()


def create_user(username, password) -> bool:

    # guardamos el salt y el hash
    salt, password_hash = hash_password(password)

    # nos conectamos a la base y preparamos el cursor para las intrucciones
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:
        # guardamos el salt y el hash de la contraseña
        cursor.execute(
            """
            INSERT INTO users (username, salt, password_hash, iterations)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(username) DO NOTHING
        """,
            (username, salt, password_hash, ITERATIONS),
        )

        connection.commit()

        # comprueba si ha habido una insercion o no
        return cursor.rowcount == 1

    finally:
        connection.close()


def get_user(username: str) -> tuple | None:

    # nos conectamos a la base y preparamos el cursor para las intrucciones
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:
        # seleccionamos el usuario
        cursor.execute(
            """
            SELECT id, username, salt, password_hash, iterations
            FROM users
            WHERE username = ?
        """,
            (username,),
        )

        # recupera el resultado la siguiente fila del SQL
        return cursor.fetchone()

    finally:
        connection.close()


def authenticate_user(username, password) -> bool:

    # obtenemos las variables de la base de datos
    user = get_user(username)

    # si no existe el usuario, retornamos False
    if user is None:
        return False

    # distribuimos los valores de la tupla
    salt = user[2]
    password_hash = user[3]
    iterations = user[4]

    # commprobamos la contraseña y devolvemos si es correcta o no
    return verify_password(password, salt, password_hash, iterations)


# almacenamos una nueva solicitud QR en la base de datos
def insert_qr_request(qr_request: dict) -> bool:

    # nos conectamos a la base de datos
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:

        # insertamos los datos de la solicitud
        cursor.execute(
            """
            INSERT INTO qr_requests (
                token_hash,
                browser_secret_hash,
                created_at,
                expires_at,
                status,
                request_nonce,
                request_ciphertext
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(token_hash) DO NOTHING
        """,
            (
                qr_request["token_hash"],
                qr_request["browser_secret_hash"],
                qr_request["created_at"],
                qr_request["expires_at"],
                qr_request["status"],
                qr_request["request_nonce"],
                qr_request["request_ciphertext"],
            ),
        )

        connection.commit()

        # comprobamos si se ha insertado la solicitud
        return cursor.rowcount == 1

    finally:
        connection.close()


# recuperamos una solicitud QR a partir del hash del token
def get_qr_request(token_hash: bytes) -> dict | None:

    # nos conectamos a la base de datos
    connection = sqlite3.connect(DB_NAME)

    # permitimos acceder a los campos por su nombre
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    try:

        # buscamos la solicitud mediante el hash del token
        cursor.execute(
            """
            SELECT *
            FROM qr_requests
            WHERE token_hash = ?
        """,
            (token_hash,),
        )

        # recuperamos la solicitud
        qr_request = cursor.fetchone()

        # comprobamos si existe
        if qr_request is None:
            return None

        # devolvemos los datos como diccionario
        return dict(qr_request)

    finally:
        connection.close()


# guardamos el justificante y autorizamos la solicitud
def store_qr_approval(
    qr_request: dict, receipt_nonce: bytes, receipt_ciphertext: bytes
) -> bool:

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:

        # actualizamos la solicitud si sigue pendiente y no ha caducado
        cursor.execute(
            """
            UPDATE qr_requests
            SET status = 'approved',
                receipt_nonce = ?,
                receipt_ciphertext = ?
            WHERE token_hash = ?
                AND status = 'pending'
                AND expires_at > CAST(strftime('%s', 'now') AS INTEGER)
                AND expires_at = ?
                AND browser_secret_hash = ?
                AND request_nonce = ?
                AND request_ciphertext = ?
        """,
            (
                receipt_nonce,
                receipt_ciphertext,
                qr_request["token_hash"],
                qr_request["expires_at"],
                qr_request["browser_secret_hash"],
                qr_request["request_nonce"],
                qr_request["request_ciphertext"],
            ),
        )

        connection.commit()

        # comprobamos si se ha autorizado la solicitud
        return cursor.rowcount == 1

    finally:
        connection.close()


# recuperamos un usuario mediante su identificador
def get_user_by_id(user_id: int) -> tuple | None:

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:

        cursor.execute(
            """
            SELECT id, username
            FROM users
            WHERE id = ?
        """,
            (user_id,),
        )

        return cursor.fetchone()

    finally:
        connection.close()


# marcamos una solicitud como consumida
def store_qr_consumption(qr_request: dict) -> bool:

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:

        # comprobamos que la solicitud siga autorizada y vigente
        cursor.execute(
            """
            UPDATE qr_requests
            SET status = 'consumed'
            WHERE token_hash = ?
                AND status = 'approved'
                AND expires_at > CAST(strftime('%s', 'now') AS INTEGER)
                AND expires_at = ?
                AND browser_secret_hash = ?
                AND request_nonce = ?
                AND request_ciphertext = ?
                AND receipt_nonce = ?
                AND receipt_ciphertext = ?
        """,
            (
                qr_request["token_hash"],
                qr_request["expires_at"],
                qr_request["browser_secret_hash"],
                qr_request["request_nonce"],
                qr_request["request_ciphertext"],
                qr_request["receipt_nonce"],
                qr_request["receipt_ciphertext"],
            ),
        )

        connection.commit()

        return cursor.rowcount == 1

    finally:
        connection.close()


# eliminamos las solicitudes de ejecuciones anteriores
def clear_qr_requests():

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:

        cursor.execute("DELETE FROM qr_requests")

        connection.commit()

    finally:
        connection.close()


def get_web_session(id_hash: bytes) -> dict | None:
    connection = sqlite3.connect(DB_NAME)
    connection.row_factory = sqlite3.Row

    try:
        row = connection.execute(
            "SELECT * FROM web_sessions WHERE id_hash = ?", (id_hash,)
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        connection.close()


def save_web_session(
    id_hash: bytes,
    nonce: bytes,
    ciphertext: bytes,
    expires_at: int,
    now: int,
    new: bool,
) -> bool:
    connection = sqlite3.connect(DB_NAME)

    try:
        if new:
            # Las revocaciones se conservan hasta la caducidad para impedir
            # que una peticion antigua vuelva a guardar una sesion cerrada.
            connection.execute("DELETE FROM web_sessions WHERE expires_at <= ?", (now,))
            cursor = connection.execute(
                """
                INSERT INTO web_sessions
                    (id_hash, nonce, ciphertext, expires_at)
                VALUES (?, ?, ?, ?)
            """,
                (id_hash, nonce, ciphertext, expires_at),
            )
        else:
            cursor = connection.execute(
                """
                UPDATE web_sessions
                SET nonce = ?, ciphertext = ?
                WHERE id_hash = ?
                    AND revoked_at IS NULL
                    AND expires_at = ?
                    AND expires_at > ?
            """,
                (nonce, ciphertext, id_hash, expires_at, now),
            )

        connection.commit()
        return cursor.rowcount == 1
    finally:
        connection.close()


def revoke_web_session(id_hash: bytes, now: int):
    connection = sqlite3.connect(DB_NAME)

    try:
        connection.execute(
            """
            UPDATE web_sessions
            SET revoked_at = ?
            WHERE id_hash = ? AND revoked_at IS NULL
        """,
            (now, id_hash),
        )
        connection.commit()
    finally:
        connection.close()
