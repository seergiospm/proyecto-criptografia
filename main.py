#libreria para crear la app web
from flask import Flask, render_template, request

#importamos la base de datos
from database import init_db, create_user, authenticate_user

#para la cookie de inicio de sesion 
from datetime import timedelta
import argparse
from flask import session, redirect, url_for

#importamos las funciones para gestionar las claves
from key_manager import generate_aes_key, load_rsa_private_key
from server_sessions import SQLiteSessionInterface

#para solicitar la contraseña sin mostrarla
from getpass import getpass

#directorio donde se almacenan las claves rsa
from init_server_keys import KEYS_DIR

#funciones para generar y almacenar las solicitudes QR
from qr_services import (
    create_qr_request,
    get_valid_qr_request,
    approve_qr_request,
    consume_qr_request
)
from database import insert_qr_request, clear_qr_requests
from qr_utils import generate_qr_image, hash_token, generate_token

#para devolver la imagen desde flask
from flask import Response, abort

#para comparar los hashes y tokens de forma segura
from hmac import compare_digest

#creamos la instancia y la almacenamos en app 
app = Flask(__name__)

#configuracion de seguridad de las cookies
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
#HTTP local: Secure y el prefijo __Host- requieren HTTPS.
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_NAME"] = "qrypto_session"
app.config["SESSION_COOKIE_PATH"] = "/"
app.config["SESSION_COOKIE_DOMAIN"] = None
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["TRUSTED_HOSTS"] = ["localhost", "127.0.0.1", "[::1]"]
app.config["SESSION_STORAGE_KEY"] = generate_aes_key()
app.session_interface = SQLiteSessionInterface()

#limitamos el tamaño de las peticiones
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024

#clave para el cifrado de las solicitudes
aes_key = generate_aes_key()

#clave privada y publica para las firmas
signing_private_key = None
signing_public_key = None


@app.context_processor
def demo_context():
    role = None
    if app.config.get("DEMO_MODE", False):
        manual_port = str(app.config["DEMO_MANUAL_PORT"])
        role = (
            "manual"
            if request.environ["SERVER_PORT"] == manual_port
            else "qr"
        )
    return {"demo_role": role}


def qr_approval_url(token):
    if app.config.get("DEMO_MODE", False):
        #El QR de B debe abrirse con la sesión manual de A, no con la de B.
        origin = f"http://127.0.0.1:{app.config['DEMO_MANUAL_PORT']}"
        return origin + url_for("qr_approve", token=token)
    return url_for("qr_approve", token=token, _external=True)

#protegemos los formularios de autenticacion
@app.before_request
def protect_auth_forms():

    #Prototipo exclusivamente local; no se confia en cabeceras de proxy.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        abort(403)

    if request.method == "GET":

        if "csrf" not in session:
            session["csrf"] = generate_token()

    if request.method == "POST":

        if request.endpoint in ("register", "login", "logout"):

            csrf = session.get("csrf")

            if not csrf or not compare_digest(
                csrf.encode("utf-8"),
                request.form.get("csrf", "").encode("utf-8")
            ):
                abort(403)


@app.after_request
def security_headers(response):
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    return response


#decorador, establece index para atender las peticiones a la ruta "/"
@app.route("/")
def index():
    #comprueba si tiene una cookie de inicio, sino te redirije a inicio/registro
    if "username" in session:
        return redirect(url_for("dashboard"))

    #generamos el token csrf de la sesion
    if "csrf" not in session:
        session["csrf"] = generate_token()

    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        #solicitamos las variables usermane y password, para poder llamar a create_user
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        #comprobamos que cumpla los requisitos
        if not username or len(password) < 12:
            return render_template(
                "register.html",
                message="Usuario obligatorio y contraseña de al menos 12 caracteres"
            )

        #registramos al usuario
        if create_user(username, password):
            return render_template(
                "register.html",
                message="Usuario registrado correctamente"
            )

        return render_template(
            "register.html",
            message="El nombre de usuario ya existe"
        )

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        #extrae los valores para authenticate_user
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        #comprueba que coincida con la base de datos
        if authenticate_user(username, password):

            #eliminamos cualquier info anterior y guardamos el user que hemos iniciado
            session.clear()
            app.session_interface.regenerate(app, session)
            session["username"] = username

            return redirect(url_for("dashboard"))

        #si devuelve False, no coinciden por lo tanto no es valido
        return render_template(
            "login.html",
            message="Usuario o contraseña incorrectos"
        )

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():

    #comprobamos si existe un usuario en la cookie
    if "username" not in session:
        return redirect(url_for("index"))

    #mostramos el panel del usuario
    return render_template(
        "dashboard.html",
        username=session["username"]
    )

@app.route("/logout", methods=["POST"])
def logout():

    #eliminamos la información de la sesión
    session.clear()

    #redirigimos a la página principal
    return redirect(url_for("index"))

#generamos una solicitud de inicio de sesion mediante QR
@app.route("/qr/start", methods=["POST"])
def qr_start():

    #comprobamos el token csrf del formulario
    csrf = session.get("csrf")

    if not csrf or not compare_digest(
        csrf.encode("utf-8"), request.form.get("csrf", "").encode("utf-8")
    ):
        abort(403)

    #comprobamos que el navegador no este autenticado
    if "username" in session:
        return redirect(url_for("dashboard"))

    #creamos una solicitud de autenticacion
    qr_request = create_qr_request(aes_key)

    #almacenamos la solicitud en la base de datos
    if not insert_qr_request(qr_request):
        abort(500)

    #vinculamos la solicitud a la sesion del navegador
    session["qr_token"] = qr_request["token"]
    session["browser_secret"] = qr_request["browser_secret"]

    return redirect(url_for("qr_wait"))


#recuperamos la solicitud vinculada al navegador
def get_browser_qr_request():

    token = session.get("qr_token")
    browser_secret = session.get("browser_secret")

    if token is None or browser_secret is None:
        return None

    #recuperamos y validamos la solicitud
    qr_request = get_valid_qr_request(aes_key, token)

    if qr_request is None:
        return None

    #comprobamos que corresponda al navegador original
    if not compare_digest(
        hash_token(browser_secret),
        qr_request["browser_secret_hash"]
    ):
        return None

    return qr_request


#mostramos la pagina de espera y el estado de la solicitud
@app.route("/qr/wait")
def qr_wait():

    if "username" in session:
        return redirect(url_for("dashboard"))

    qr_request = get_browser_qr_request()

    if qr_request is None:
        return render_template(
            "qr_wait.html",
            status="expired"
        ), 200, {"Cache-Control": "no-store"}

    return render_template(
        "qr_wait.html",
        status=qr_request["status"],
        demo_approval_url=(
            qr_approval_url(session["qr_token"])
            if app.config.get("DEMO_MODE", False)
            else None
        ),
    ), 200, {"Cache-Control": "no-store"}


#devolvemos la imagen del codigo QR
@app.route("/qr/image")
def qr_image():

    token = session.get("qr_token")
    browser_secret = session.get("browser_secret")

    if token is None or browser_secret is None:
        abort(403)

    #recuperamos y validamos la solicitud
    qr_request = get_valid_qr_request(aes_key, token)

    if qr_request is None:
        abort(404)

    #comprobamos que corresponde al navegador original
    if not compare_digest(
        hash_token(browser_secret),
        qr_request["browser_secret_hash"]
    ):
        abort(403)

    if qr_request["status"] != "pending":
        abort(403)

    #La URL usa el mismo host local validado y el esquema de la peticion.
    approval_url = qr_approval_url(token)

    #generamos la imagen del QR
    image = generate_qr_image(approval_url)

    return Response(
        image,
        mimetype="image/png",
        headers={"Cache-Control": "no-store"}
    )


#permitimos autorizar una solicitud desde una sesion autenticada
@app.route("/approve/<token>", methods=["GET", "POST"])
def qr_approve(token):

    #comprobamos que el usuario este autenticado
    if "username" not in session:
        return redirect(url_for("login"))

    #recuperamos y validamos la solicitud
    qr_request = get_valid_qr_request(aes_key, token)

    if qr_request is None:
        abort(404)

    #comprobamos que la solicitud siga pendiente
    if qr_request["status"] != "pending":
        abort(409)

    if request.method == "POST":

        #comprobamos el token csrf del formulario
        csrf = session.get("csrf")

        if not csrf or not compare_digest(
            csrf.encode("utf-8"),
            request.form.get("csrf", "").encode("utf-8")
        ):
            abort(403)

        #comprobamos que la clave de firma este disponible
        if signing_private_key is None:
            abort(503)

        #autorizamos la solicitud mediante el usuario autenticado
        if not approve_qr_request(
            aes_key,
            signing_private_key,
            token,
            session["username"]
        ):
            abort(409)

        #mostramos el resultado sin revelar datos secretos
        print("Autorizacion correcta: justificante RSA-PSS verificado y protegido con AES-GCM")

        return render_template(
            "qr_approve.html",
            approved=True
        ), 200, {"Cache-Control": "no-store",
                 "Referrer-Policy": "no-referrer"}

    #generamos el token csrf si no existe
    if "csrf" not in session:
        session["csrf"] = generate_token()

    #mostramos la pagina de confirmacion
    return render_template(
        "qr_approve.html",
        token=token,
        username=session["username"],
        approved=False
    ), 200, {"Cache-Control": "no-store",
             "Referrer-Policy": "no-referrer"}


#completamos el inicio de sesion mediante QR
@app.route("/qr/consume", methods=["POST"])
def qr_consume():

    if "username" in session:
        return redirect(url_for("dashboard"))

    #comprobamos el token csrf
    csrf = session.get("csrf")

    if not csrf or not compare_digest(
        csrf.encode("utf-8"),
        request.form.get("csrf", "").encode("utf-8")
    ):
        abort(403)

    #recuperamos los datos del navegador
    token = session.get("qr_token")
    browser_secret = session.get("browser_secret")

    if token is None or browser_secret is None:
        abort(403)

    #comprobamos que la clave publica este disponible
    if signing_public_key is None:
        abort(503)

    #consumimos la solicitud y recuperamos el usuario
    username = consume_qr_request(
        aes_key,
        signing_public_key,
        token,
        browser_secret
    )

    if username is None:
        abort(409)

    #eliminamos los datos anteriores de la sesion
    session.clear()
    app.session_interface.regenerate(app, session)

    #establecemos la nueva sesion autenticada
    session["username"] = username

    print("Inicio de sesion QR completado correctamente")

    return redirect(url_for("dashboard"))


#main
if __name__ == "__main__":

    parser = argparse.ArgumentParser(description="Autenticación QR local")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Abre dos pestañas con sesiones independientes (puertos 5000 y 5001)",
    )
    args = parser.parse_args()

    #solicitamos la contraseña de las claves rsa
    password = getpass(
        "Contraseña de las claves del servidor: "
    ).encode("utf-8")

    try:

        #recuperamos la clave privada de firma
        signing_private_key = load_rsa_private_key(
            KEYS_DIR / "server_signing_private.pem",
            password
        )

        #obtenemos la clave publica
        signing_public_key = signing_private_key.public_key()

    except (OSError, ValueError, TypeError):

        print("No se ha podido cargar la clave RSA")
        raise SystemExit(1)

    finally:

        #eliminamos la referencia a la contraseña
        del password

    print("Clave RSA de firma cargada correctamente")

    init_db()
    clear_qr_requests()

    if args.demo:
        from demo import run_demo
        run_demo(app)
    else:
        app.run(
            host="127.0.0.1",
            port=5000,
            debug=False,
            use_reloader=False,
        )
