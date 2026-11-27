#libreria para crear la app web
from flask import Flask, render_template

#importamos la base de datos
from database import init_db

#creamos la instancia y la almacenamos en app 
app = Flask(__name__)

#decorador, establece index para atender las peticiones a la ruta "/"
@app.route("/")
def index():
    return render_template("index.html")

#main
if __name__ == "__main__":
    init_db()
    app.run()