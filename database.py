#libreria para laa base de datos local
import sqlite3

#importamos las funciones criptograficas de auth
from auth import hash_password, verify_password, ITERATIONS

#nombre de la base de datos
DB_NAME = "qrypto.db"

def init_db():

    #conecta la base de datos, y si no existe la crea
    connection = sqlite3.connect(DB_NAME)

    #cursor se usa para poder ejecutar instrucciones en SQL
    cursor = connection.cursor()

    #creamos la base de datos (si esta no existe)
    cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                iterations INTEGER NOT NULL
            )
        """)

    #creamos la tabla de solicitudes QR (si no existe)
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

    #confirmamos los cambios y cerramos
    connection.commit()
    connection.close()

def create_user(username, password)-> bool:

    #guardamos el salt y el hash
    salt, password_hash = hash_password(password)

    #nos conectamos a la base y preparamos el cursor para las intrucciones
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:
        #guardamos el salt y el hash de la contraseña
        cursor.execute("""
            INSERT INTO users (username, salt, password_hash, iterations)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(username) DO NOTHING
        """, (username, salt, password_hash, ITERATIONS)
        )

        connection.commit()

        #comprueba si ha habido una insercion o no 
        return cursor.rowcount == 1

    finally:
        connection.close()

def get_user(username: str)-> tuple | None:

    #nos conectamos a la base y preparamos el cursor para las intrucciones 
    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    try:
        #seleccionamos el usuario
        cursor.execute("""
            SELECT id, username, salt, password_hash, iterations
            FROM users
            WHERE username = ?
        """, (username,)
        )

        #recupera el resultado la siguiente fila del SQL
        return cursor.fetchone()

    finally:
        connection.close()

def authenticate_user(username, password)-> bool:

    #obtenemos las variables de la base de datos
    user = get_user(username)

    #si no existe el usuario, retornamos False
    if user is None:
        return False

    #distribuimos los valores de la tupla
    salt=user[2]
    password_hash=user[3]
    iterations=user[4]  

    #commprobamos la contraseña y devolvemos si es correcta o no
    return verify_password(password, salt, password_hash, iterations)