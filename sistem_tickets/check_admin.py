import sqlite3
from werkzeug.security import generate_password_hash
import app

nueva_clave_kevin = "123456"  # Cámbiala por la contraseña que desees para Kevin
rol_correcto = "Agente"        # O "Admin" si corresponde

with sqlite3.connect(app.DB_PATH, timeout=15) as conn:
    conn.execute(
        """
        UPDATE usuarios
        SET rol = ?, password_hash = ?, activo = 1
        WHERE usuario_acceso = ?
        """,
        (rol_correcto, generate_password_hash(nueva_clave_kevin), "kevin.llanas"),
    )

print("Usuario kevin.llanas corregido.")