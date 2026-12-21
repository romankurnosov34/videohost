import os
import re
import secrets
import sqlite3
import uuid
from functools import wraps

from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, 'database.db')
UPLOADS = os.path.join(BASE, 'uploads')
ALLOWED = {'mp4', 'webm', 'ogg'}
STATUSES = {'public': 'Доступно всем', 'users': 'Только для авторизованных', 'admin': 'Только администратору', 'blocked': 'Заблокировано'}

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024


def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error):
    if 'db' in g:
        g.db.close()


def init_db():
    os.makedirs(UPLOADS, exist_ok=True)
    con = sqlite3.connect(DB)
    con.executescript('''
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, login TEXT UNIQUE, password TEXT, role TEXT DEFAULT 'user');
        CREATE TABLE IF NOT EXISTS videos (id INTEGER PRIMARY KEY, title TEXT, description TEXT, filename TEXT,
            user_id INTEGER, status TEXT DEFAULT 'public', comments_on INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS likes (user_id INTEGER, video_id INTEGER, value INTEGER, PRIMARY KEY (user_id, video_id));
        CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY, video_id INTEGER, user_id INTEGER, text TEXT);
    ''')
    columns = [row[1] for row in con.execute('PRAGMA table_info(users)')]
    for column in ('name', 'email'):
        if column not in columns:
            con.execute(f'ALTER TABLE users ADD COLUMN {column} TEXT')
    if not con.execute("SELECT 1 FROM users WHERE role = 'admin'").fetchone():
        con.execute("INSERT INTO users (login, password, role) VALUES (?, ?, 'admin')",
                    ('admin', generate_password_hash('admin123')))
    con.commit()
    con.close()


@app.before_request
def load_user():
    g.user = None
    if 'user_id' in session:
        g.user = db().execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    if request.method == 'POST' and request.form.get('token') != session.get('token'):
        abort(400)


@app.context_processor
def token():
    if 'token' not in session:
        session['token'] = secrets.token_hex(16)
    return {'token': session['token'], 'statuses': STATUSES}


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if g.user is None:
                flash('Сначала войдите в аккаунт')
                return redirect(url_for('login'))
            if g.user['role'] not in roles:
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator


def get_video(video_id):
    video = db().execute('SELECT v.*, u.login FROM videos v JOIN users u ON u.id = v.user_id WHERE v.id = ?',
                         (video_id,)).fetchone()
    if video is None:
        abort(404)
    admin = g.user is not None and g.user['role'] == 'admin'
    if video['status'] in ('admin', 'blocked') and not admin:
        abort(403)
    if video['status'] == 'users' and g.user is None:
        abort(403)
    return video


@app.route('/')
def index():
    query = 'SELECT v.*, u.login FROM videos v JOIN users u ON u.id = v.user_id '
    if g.user is None:
        query += "WHERE v.status = 'public' "
    elif g.user['role'] != 'admin':
        query += "WHERE v.status IN ('public', 'users') "
    videos = db().execute(query + 'ORDER BY v.id DESC').fetchall()
    return render_template('index.html', videos=videos)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form['name'].strip()
        email = request.form['email'].strip().lower()
        login_name = request.form['login'].strip()
        password = request.form['password']
        taken = db().execute('SELECT 1 FROM users WHERE login = ? OR email = ?', (login_name, email)).fetchone()
        if len(name) < 2 or len(login_name) < 3:
            flash('Имя от 2 символов, логин от 3')
        elif not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
            flash('Неверный формат почты')
        elif len(password) < 8 or password.isdigit() or password.isalpha():
            flash('Пароль от 8 символов, с буквами и цифрами')
        elif password != request.form['confirm']:
            flash('Пароли не совпадают')
        elif taken:
            flash('Такой логин или почта уже заняты')
        else:
            db().execute('INSERT INTO users (name, email, login, password) VALUES (?, ?, ?, ?)',
                         (name, email, login_name, generate_password_hash(password)))
            db().commit()
            flash('Регистрация прошла успешно, войдите')
            return redirect(url_for('login'))
    return render_template('auth.html', mode='register')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        value = request.form['login'].strip()
        user = db().execute('SELECT * FROM users WHERE login = ? OR email = ?', (value, value.lower())).fetchone()
        if user and check_password_hash(user['password'], request.form['password']):
            session.clear()
            session['user_id'] = user['id']
            return redirect(url_for('index'))
        flash('Неверный логин или пароль')
    return render_template('auth.html', mode='login')


@app.post('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


@app.route('/upload', methods=['GET', 'POST'])
@role_required('user', 'admin')
def upload():
    if request.method == 'POST':
        title = request.form['title'].strip()
        file = request.files.get('video')
        ext = file.filename.rsplit('.', 1)[-1].lower() if file and '.' in file.filename else ''
        if not title or ext not in ALLOWED:
            flash('Укажите название и выберите файл mp4, webm или ogg')
        else:
            filename = f'{uuid.uuid4().hex}.{ext}'
            file.save(os.path.join(UPLOADS, filename))
            db().execute('INSERT INTO videos (title, description, filename, user_id) VALUES (?, ?, ?, ?)',
                         (title, request.form['description'].strip(), filename, g.user['id']))
            db().commit()
            flash('Видео загружено')
            return redirect(url_for('index'))
    return render_template('upload.html')


@app.route('/video/<int:video_id>')
def watch(video_id):
    video = get_video(video_id)
    count = 'SELECT COUNT(*) FROM likes WHERE video_id = ? AND value = ?'
    likes = db().execute(count, (video_id, 1)).fetchone()[0]
    dislikes = db().execute(count, (video_id, -1)).fetchone()[0]
    comments = db().execute('SELECT c.*, u.login FROM comments c JOIN users u ON u.id = c.user_id '
                            'WHERE c.video_id = ? ORDER BY c.id DESC', (video_id,)).fetchall()
    mine = 0
    if g.user:
        row = db().execute('SELECT value FROM likes WHERE user_id = ? AND video_id = ?', (g.user['id'], video_id)).fetchone()
        mine = row['value'] if row else 0
    commented = g.user is not None and any(c['user_id'] == g.user['id'] for c in comments)
    return render_template('video.html', mine=mine, commented=commented, video=video,
                           likes=likes, dislikes=dislikes, comments=comments)

@app.route('/file/<int:video_id>')
def video_file(video_id):
    return send_from_directory(UPLOADS, get_video(video_id)['filename'])


@app.post('/video/<int:video_id>/rate/<any(like, dislike):action>')
@role_required('user', 'admin')
def rate(video_id, action):
    get_video(video_id)
    value = 1 if action == 'like' else -1
    key = (g.user['id'], video_id)
    old = db().execute('SELECT value FROM likes WHERE user_id = ? AND video_id = ?', key).fetchone()
    if old and old['value'] == value:
        db().execute('DELETE FROM likes WHERE user_id = ? AND video_id = ?', key)
        value = 0
    else:
        db().execute('INSERT OR REPLACE INTO likes VALUES (?, ?, ?)', (*key, value))
    db().commit()
    count = 'SELECT COUNT(*) FROM likes WHERE video_id = ? AND value = ?'
    return jsonify(mine=value,
                   like=db().execute(count, (video_id, 1)).fetchone()[0],
                   dislike=db().execute(count, (video_id, -1)).fetchone()[0])


@app.post('/video/<int:video_id>/comment')
@role_required('user', 'admin')
def comment(video_id):
    if not get_video(video_id)['comments_on']:
        abort(403)
    text = request.form['text'].strip()[:1000]
    if not text:
        return jsonify(error='Комментарий пустой'), 400
    if db().execute('SELECT 1 FROM comments WHERE video_id = ? AND user_id = ?', (video_id, g.user['id'])).fetchone():
        return jsonify(error='Вы уже оставили комментарий к этому видео'), 409
    db().execute('INSERT INTO comments (video_id, user_id, text) VALUES (?, ?, ?)', (video_id, g.user['id'], text))
    db().commit()
    return jsonify(login=g.user['login'], text=text)


@app.route('/admin')
@role_required('admin')
def admin():
    authors = db().execute('SELECT u.id, u.login, COUNT(v.id) AS total FROM users u '
                           'JOIN videos v ON v.user_id = u.id GROUP BY u.id ORDER BY u.login').fetchall()
    users = db().execute('SELECT COUNT(*) FROM users').fetchone()[0]
    return render_template('admin.html', authors=authors, users=users)


@app.route('/admin/user/<int:user_id>')
@role_required('admin')
def admin_user(user_id):
    author = db().execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if author is None:
        abort(404)
    videos = db().execute('SELECT * FROM videos WHERE user_id = ? ORDER BY id DESC', (user_id,)).fetchall()
    return render_template('admin_user.html', author=author, videos=videos)


@app.post('/admin/video/<int:video_id>')
@role_required('admin')
def restrict(video_id):
    status = request.form['status']
    if status not in STATUSES:
        abort(400)
    video = db().execute('SELECT user_id FROM videos WHERE id = ?', (video_id,)).fetchone()
    if video is None:
        abort(404)
    db().execute('UPDATE videos SET status = ?, comments_on = ? WHERE id = ?',
                 (status, 1 if 'comments_on' in request.form else 0, video_id))
    db().commit()
    flash('Ограничения сохранены')
    return redirect(url_for('admin_user', user_id=video['user_id']))


@app.errorhandler(413)
def too_large(error):
    return 'Файл больше 200 МБ. Вернитесь назад и выберите другой.', 413


init_db()

if __name__ == '__main__':
    app.run()
