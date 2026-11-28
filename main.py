#libreria para crear la app web
from flask import Flask, render_template, request

#importamos la base de datos
from database import init_db, create_user, authenticate_user

#para la cookie de inicio de sesion 
import os
from flask import session, redirect, url_for

#importamos la generacion de la clave AES
from key_manager import generate_aes_key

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

#main
if __name__ == "__main__":
    init_db()
    app.run()