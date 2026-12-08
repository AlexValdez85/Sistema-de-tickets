import sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path
from flask import Flask, redirect, render_template, request, url_for, flash, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = 'clave_secreta_tickets_local'

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "tickets_limpia.db"
ESTADOS_VALIDOS = {"Abierto", "En proceso", "Cerrado"}
PRIORIDADES_VALIDAS = {'Baja', 'Media', 'Alta'}
ROLES_VALIDOS = {'Soporte', 'Agente', 'Solicitante', 'Admin'}

def conectar():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def inicializar_bd():
    with conectar() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tickets (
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
        columnas_tickets = [
            fila['name'] for fila in conn.execute('PRAGMA table_info(tickets)').fetchall()
        ]
        if 'comentario_cierre' not in columnas_tickets:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN comentario_cierre TEXT DEFAULT ''"
            )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL,
                usuario_acceso TEXT UNIQUE NOT NULL,
                rol TEXT NOT NULL DEFAULT 'Agente',
                fecha_alta TEXT NOT NULL
            )
            """
        )
    columnas_usuarios = [
        fila['name'] for fila in conn.execute('PRAGMA table_info(usuarios)').fetchall()
    ]
    if "password_hash" not in columnas_usuarios:
        conn.execute(
            "ALTER TABLE usuarios ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''"
        )
    if "activo" not in columnas_usuarios:
        conn.execute(
            "ALTER TABLE usuarios ADD COLUMN activo INTEGER NOT NULL DEFAULT 1"
        )

    admin_actual = conn.execute(
            "SELECT id, password_hash FROM usuarios WHERE usuario_acceso = ?",
            ("admin",),
        ).fetchone()

    if not admin_actual:
        conn.execute(
            """
            INSERT INTO usuarios (nombre, usuario_acceso, password_hash, rol, activo, fecha_alta)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (
                "Administrador Inicial",
                "admin",
                generate_password_hash("admin123"),
                "Admin",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
    elif not admin_actual["password_hash"]:
        conn.execute(
            """
            UPDATE usuarios
            SET password_hash = ?, activo = 1
            WHERE id = ?
            """,
            (generate_password_hash("admin123"), admin_actual["id"]),
        )

def requiere_login(func):
    @wraps(func)
    def envoltura(*args, **kwargs):
        if "usuario_id" not in session:
            flash("Inicia sesión para acceder al sistema de tickets.", "error")
            return redirect(url_for("login"))
        return func(*args, **kwargs)

    return envoltura


def requiere_admin(func):
    @wraps(func)
    def envoltura(*args, **kwargs):
        if session.get("usuario_rol") != "Admin":
            flash("Acceso denegado: esta sección es solo para administradores.", "error")
            return redirect(url_for("index"))
        return func(*args, **kwargs)

    return envoltura

def generar_folio(conn):
    fila = conn.execute("SELECT COALESCE(MAX(id), 0) + 1 AS siguiente FROM tickets").fetchone()
    return f"TCK-{fila['siguiente']:04d}"

@app.route('/login', methods=['GET', 'POST'])
def login():
    if "usuario_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        usuario_acceso = request.form.get("usuario_acceso", "").strip().lower()
        password = request.form.get("password", "").strip()

        with conectar() as conn:
            user = conn.execute(
                """
                SELECT id, nombre, usuario_acceso, rol, password_hash, activo
                FROM usuarios
                WHERE LOWER (TRIM(usuario_acceso)) = ?
                """,
                (usuario_acceso,),
            ).fetchone()

        if not user:
            flash(f"No existe el usuario '{usuario_acceso}'.", "error")
            return redirect(url_for("login"))

        if user['activo'] != 1:
            flash("El usuario esta inactivo.", "error")
            return redirect(url_for("login"))

        if not user['password_hash'] or not check_password_hash(user['password_hash'], password):
            flash("Usuario o contraseña incorrectos", "error")
            return redirect(url_for("login"))
        
        session['usuario_id'] = user['id']
        session['usuario_nombre'] = user['nombre']
        session['usuario_acceso'] = user['usuario_acceso']
        session['usuario_rol'] = user['rol']
        flash(f"Bienvenido, {user['nombre']}!", "ok")
        return redirect(url_for("index"))
       
    return render_template("login.html")

@app.route('/logout', methods=['POST'])
@requiere_login
def logout():
    session.clear()
    flash("Has cerrado sesión correctamente.", "ok")
    return redirect(url_for("login"))


@app.route('/', methods=['GET'])
@requiere_login
def index():
    estado_filtro = request.args.get('estado', '').strip()

    with conectar() as conn:
        if estado_filtro in ESTADOS_VALIDOS:
            tickets = conn.execute(
                """
                SELECT id, folio, fecha, usuario, asunto, prioridad, descripcion, estado, comentario_cierre
                FROM tickets
                WHERE estado = ?
                ORDER BY id ASC
                """,
                (estado_filtro,),
            ).fetchall()
        else:
            estado_filtro = ""
            tickets = conn.execute(
                """
                SELECT id, folio, fecha, usuario, asunto, prioridad, descripcion, estado, comentario_cierre
                FROM tickets
                ORDER BY id ASC
                """  
            ).fetchall()

        cierres = conn.execute(
            """
            SELECT folio, usuario, asunto, comentario_cierre
            FROM tickets
            WHERE estado = 'Cerrado'
              AND TRIM(COALESCE(comentario_cierre, '')) != ''
            ORDER BY id ASC
            """
        ).fetchall()

        usuarios_activos = conn.execute(
            """SELECT nombre, usuario_acceso, rol
            FROM usuarios 
            WHERE activo = 1
            ORDER BY id ASC
            """
        ).fetchall()

    return render_template(
        "index.html", 
        tickets=tickets,
        cierres=cierres,
        usuarios=usuarios_activos,
        estado_filtro=estado_filtro,
        estados=sorted(ESTADOS_VALIDOS),
    )

@app.route('/usuarios', methods=['GET','POST'])
@requiere_login
@requiere_admin
def usuarios():
    if request.method == 'POST':
        nombre = request.form.get("nombre", "").strip()
        usuario_acceso = request.form.get("usuario_acceso", "").strip().lower()
        password = request.form.get("password", "").strip()
        rol = request.form.get("rol", "Agente").strip().capitalize()

        if rol not in ROLES_VALIDOS:
            rol = 'Agente'

        if not nombre or not usuario_acceso:
            flash("Nombre y usuario de acceso son obligatorios.", "error")
            return redirect(url_for('usuarios'))

        if len(password) < 4:
            flash("La contraseña debe tener al menos 4 caracteres.", "error")
            return redirect(url_for('usuarios'))

        password_hash = generate_password_hash(password)
        fecha_alta = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            with conectar() as conn:
                conn.execute(
                    """
                    INSERT INTO usuarios (nombre, usuario_acceso, password_hash, rol, activo, fecha_alta)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (nombre, usuario_acceso, password_hash, rol, fecha_alta),
                )
            flash(f"Usuario '{usuario_acceso}' agregado con éxito.", "ok")
        except sqlite3.IntegrityError:
            flash(f"El usuario '{usuario_acceso}' ya existe.", "error")

        return redirect(url_for('usuarios'))

    with conectar() as conn:
        lista_usuarios = conn.execute(
            """
            SELECT id, nombre, usuario_acceso, rol, activo, fecha_alta
            FROM usuarios
            ORDER BY id ASC
            """
        ).fetchall()

    return render_template(
        "usuarios.html", 
        usuarios=lista_usuarios, 
        roles=sorted(ROLES_VALIDOS)
    )

@app.route('/crear', methods=['POST'])
@requiere_login
def crear_ticket():
    usuario = request.form.get("usuario", "").strip()
    asunto = request.form.get("asunto", "").strip()
    prioridad = request.form.get("prioridad", "Media").strip().capitalize()
    descripcion = request.form.get("descripcion", "").strip()

    if prioridad not in PRIORIDADES_VALIDAS:
        prioridad = 'Media'

    if usuario and asunto:
        fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with conectar() as conn:
            folio = generar_folio(conn)
            conn.execute(
                """
                INSERT INTO tickets (folio, fecha, usuario, asunto, prioridad, descripcion, estado)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (folio, fecha, usuario, asunto, prioridad, descripcion, "Abierto"),
            )
        flash(f"Ticket '{folio}' creado con éxito.", "ok")

    return redirect(url_for('index'))


@app.route('/estado/<int:ticket_id>', methods=['POST'])
@requiere_login
def cambiar_estado(ticket_id):
    raw_estado = request.form.get("estado", "").strip().lower()
    mapa_estados = {estado.lower(): estado for estado in ESTADOS_VALIDOS}
    nuevo_estado = mapa_estados.get(raw_estado, "")
    comentario = request.form.get("comentario_cierre", "").strip()

    if nuevo_estado not in ESTADOS_VALIDOS:
        flash(f"Estado no válido: '{request.form.get('estado', '')}'.", "error")
        return redirect(url_for("index"))
    
    with conectar() as conn:
        actual = conn.execute(
            'SELECT folio, comentario_cierre FROM tickets WHERE id = ?',
            (ticket_id,),
        ).fetchone()

        if not actual:
            flash('No se encontro el ticket', 'error')
            return redirect(url_for('index'))

        comentario_final = comentario if comentario else (actual['comentario_cierre'] or '')

        if nuevo_estado == 'Cerrado' and not comentario_final:
            flash(
                f"Para cerrar el ticket {actual['folio']}, escribe que se realizo en el cuadro de comentarios.",
                "error",
            )
            return redirect(url_for('index'))

        conn.execute(
            'UPDATE tickets SET estado = ?, comentario_cierre = ? WHERE id = ?',
            (nuevo_estado, comentario_final, ticket_id),
        )
        flash(f"Ticket {actual['folio']} actualizado a '{nuevo_estado}'.", 'ok')

    return redirect(url_for('index'))


if __name__ == "__main__":
    inicializar_bd()
    app.run(debug=True)