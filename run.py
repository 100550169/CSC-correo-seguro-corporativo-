"""
run.py — Punto de entrada: arranca la aplicación en http://127.0.0.1:5000

Uso (con el entorno virtual activado):
    python run.py

Se escucha SOLO en 127.0.0.1 (localhost): la aplicación no es accesible
desde otros equipos de la red. Para un despliegue real haría falta HTTPS
(TLS) delante, que queda fuera del alcance de la práctica.
"""

from securemail import create_app

app = create_app()

if __name__ == "__main__":
    # debug=False: el modo debug de Flask permite ejecutar código desde el
    # navegador si hay un error; nunca debe activarse en algo "seguro".
    app.run(host="127.0.0.1", port=5000, debug=False)
