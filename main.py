#libreria para crear la app web
from flask import Flask, render_template, request

#importamos la base de datos
from database import init_db, create_user, authenticate_user

#para la cookie de inicio de sesion 
import os
from flask import session, redirect, url_for

#importamos la generacion de la clave AES
from key_manager import generate_aes_key

#funciones para generar y almacenar las solicitudes QR
from qr_services import create_qr_request, get_valid_qr_request
from database import insert_qr_request
from qr_utils import generate_qr_image, hash_token, generate_token

#para devolver la imagen desde flask
from flask import Response, abort

#para comparar los hashes y tokens de forma segura
from hmac import compare_digest

#creamos la instancia y la almacenamos en app 
app = Flask(__name__)

#clave para la cookie
app.secret_key = os.urandom(32)

#clave para el cifrado de las solicitudes
aes_key = generate_aes_key()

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


#mostramos la pagina de espera
@app.route("/qr/wait")
def qr_wait():

    token = session.get("qr_token")

    if token is None:
        return redirect(url_for("index"))

    return render_template("qr_wait.html")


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

    #direccion local de prueba, configurable para el acceso mediante https
    base_url = os.environ.get("QR_PUBLIC_BASE_URL", "http://127.0.0.1:5000")
    approval_url = base_url.rstrip("/") + "/approve/" + token

    #generamos la imagen del QR
    image = generate_qr_image(approval_url)

    return Response(
        image,
        mimetype="image/png",
        headers={"Cache-Control": "no-store"}
    )


#main
if __name__ == "__main__":
    init_db()
    app.run()
