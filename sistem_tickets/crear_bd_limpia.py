import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash
import app

nueva_bd = app.BASE_DIR / "tickets_limpia.db"
if nueva_bd.exists():
    nueva_bd.unlink()

conn = sqlite3.connect(nueva_bd, timeout=15)
conn.row_factory = sqlite3.Row

with conn:
    conn.execute(
        """
        CREATE TABLE tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            folio TEXT UNIQUE NOT NULL,
            fecha TEXT NOT NULL,
            usuario TEXT NOT NULL,
            asunto TEXT NOT NULL,
            prioridad TEXT NOT NULL,
            descripcion TEXT NOT NULL,
            estado TEXT NOT NULL DEFAULT 'Abierto',
            comentario_cierre TEXT DEFAULT ''
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            usuario_acceso TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL DEFAULT '',
            rol TEXT NOT NULL DEFAULT 'Agente',
            activo INTEGER NOT NULL DEFAULT 1,
            fecha_alta TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO usuarios (nombre, usuario_acceso, password_hash, rol, activo, fecha_alta)
        VALUES (?, ?, ?, ?, 1, ?)
        """,
        (
            "Administrador",
            "admin",
            generate_password_hash("admin123"),
            "Admin",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )

conn.close()