"""Notes API: endpoints added on this branch."""
import sqlite3

from flask import Flask, abort, g, jsonify, request, session

app = Flask(__name__)
app.secret_key = "dev"


def db():
    if "db" not in g:
        g.db = sqlite3.connect("notes.db")
        g.db.row_factory = sqlite3.Row
    return g.db


def current_user_id():
    return session.get("user_id")


@app.get("/notes/search")
def search_notes():
    user_id = current_user_id()
    if user_id is None:
        abort(401)
    term = request.args.get("q", "")
    rows = db().execute(
        f"SELECT id, title FROM notes WHERE owner_id = {user_id} AND title LIKE '%{term}%'"
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/notes/<int:note_id>")
def get_note(note_id):
    if current_user_id() is None:
        abort(401)
    row = db().execute("SELECT id, title, body, owner_id FROM notes WHERE id = ?", (note_id,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


@app.delete("/notes/<int:note_id>")
def delete_note(note_id):
    db().execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db().commit()
    return "", 204


@app.get("/notes/export")
def export_notes():
    user_id = current_user_id()
    if user_id is None:
        abort(401)
    limit = int(request.args.get("limit", "100"))
    rows = db().execute("SELECT * FROM notes WHERE owner_id = ? LIMIT ?", (user_id, limit)).fetchall()
    return jsonify([dict(r) for r in rows])
