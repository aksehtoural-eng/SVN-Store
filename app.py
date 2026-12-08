import os, sqlite3, secrets, json, hmac, hashlib
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import urlparse
import requests
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get('SVN_DATA_DIR', BASE / 'data'))
UPLOADS = DATA / 'receipts'
DATA.mkdir(parents=True, exist_ok=True)
UPLOADS.mkdir(parents=True, exist_ok=True)
DB = DATA / 'svn.sqlite3'
ALLOWED = {'png', 'jpg', 'jpeg', 'webp', 'pdf'}
app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET') or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=5 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '0') == '1')


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS plans (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, data_size_gb TEXT NOT NULL, expire_days TEXT NOT NULL, remote_plan_id INTEGER NOT NULL, price INTEGER NOT NULL, description TEXT DEFAULT '', active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, customer_name TEXT NOT NULL, contact TEXT NOT NULL, username TEXT NOT NULL, plan_id INTEGER NOT NULL, amount INTEGER NOT NULL, receipt TEXT, status TEXT NOT NULL DEFAULT 'pending', remote_id TEXT, subscription_url TEXT, created_at TEXT NOT NULL, reviewed_at TEXT, note TEXT DEFAULT '', FOREIGN KEY(plan_id) REFERENCES plans(id));
        ''')
        if not c.execute('SELECT 1 FROM admins LIMIT 1').fetchone():
            username = os.environ.get('ADMIN_USERNAME', 'toural')
            password = os.environ.get('ADMIN_PASSWORD', '12345678tT')
            if not password:
                password = '12345678tT'
            c.execute('INSERT INTO admins(username,password_hash) VALUES(?,?)', (username, generate_password_hash(password)))
        if not c.execute('SELECT 1 FROM plans LIMIT 1').fetchone():
            c.executemany('INSERT INTO plans(title,data_size_gb,expire_days,remote_plan_id,price,description) VALUES(?,?,?,?,?,?)', [
                ('اقتصادی ۳۰ روزه', '30', '30', 1, 120000, '۳۰ گیگابایت · یک ماه'),
                ('استاندارد ۳۰ روزه', '60', '30', 1, 190000, '۶۰ گیگابایت · یک ماه'),
                ('حرفه‌ای ۶۰ روزه', '120', '60', 1, 340000, '۱۲۰ گیگابایت · دو ماه')])
        defaults = {'site_name':'SVN', 'card_number':'', 'card_holder':'', 'gozarban_url':'https://gozarban.com', 'gozarban_token':'', 'auth_scheme':'Bearer'}
        for k,v in defaults.items(): c.execute('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)',(k,v))


def setting(key):
    with db() as c:
        r = c.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone()
        return r['value'] if r else ''


def set_setting(key, value):
    with db() as c: c.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,value))


def csrf_token():
    if 'csrf' not in session: session['csrf'] = secrets.token_urlsafe(24)
    return session['csrf']
app.jinja_env.globals['csrf_token'] = csrf_token
app.jinja_env.globals['site_name'] = lambda: setting('site_name') or 'SVN'

@app.before_request
def csrf_protect():
    if request.method == 'POST':
        sent = request.form.get('_csrf', '')
        if not sent or not hmac.compare_digest(sent, session.get('csrf', '')): abort(400, 'درخواست نامعتبر است؛ صفحه را تازه‌سازی کنید.')


def admin_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get('admin_id'): return redirect(url_for('login', next=request.path))
        return fn(*a, **kw)
    return wrapped


def allowed_file(name): return '.' in name and name.rsplit('.',1)[1].lower() in ALLOWED


def gozarban_request(method, path, **kwargs):
    base = setting('gozarban_url').strip().rstrip('/')
    token = setting('gozarban_token').strip()
    if not token: raise RuntimeError('توکن گذربان در تنظیمات ثبت نشده است.')
    parsed = urlparse(base)
    if parsed.scheme != 'https' and parsed.hostname not in ('localhost','127.0.0.1'):
        raise RuntimeError('برای امنیت، آدرس پنل باید HTTPS باشد.')
    headers = {'Accept':'application/json', 'Authorization': f"{setting('auth_scheme').strip() or 'Bearer'} {token}"}
    headers.update(kwargs.pop('headers', {}))
    response = requests.request(method, base + path, headers=headers, timeout=25, **kwargs)
    if not response.ok:
        raise RuntimeError(f'خطای API گذربان ({response.status_code}): {response.text[:500]}')
    return response.json() if response.content else {}


def extract_subscription(data):
    ext = data.get('external_data') or {}
    links = ext.get('links') or []
    return (ext.get('subscription_url') or (links[0] if links else ''), str(data.get('id') or ext.get('username') or ''))

@app.route('/')
def home():
    with db() as c: plans = c.execute('SELECT * FROM plans WHERE active=1 ORDER BY price').fetchall()
    return render_template('home.html', plans=plans, card=setting('card_number'), holder=setting('card_holder'))

@app.route('/order', methods=['POST'])
def create_order():
    try:
        plan_id = int(request.form.get('plan_id','0'))
    except ValueError: abort(400)
    name = request.form.get('customer_name','').strip()[:80]
    contact = request.form.get('contact','').strip()[:120]
    username = request.form.get('username','').strip().lower()[:40]
    file = request.files.get('receipt')
    if not name or not contact or not username or not file or not file.filename or not allowed_file(file.filename):
        flash('همه فیلدها را کامل کنید و رسید JPG، PNG، WEBP یا PDF بفرستید.','error'); return redirect(url_for('home')+'#plans')
    with db() as c: plan = c.execute('SELECT * FROM plans WHERE id=? AND active=1',(plan_id,)).fetchone()
    if not plan: abort(400)
    safe = secure_filename(file.filename)
    stored = secrets.token_hex(16) + '_' + safe
    file.save(UPLOADS / stored)
    with db() as c:
        cur = c.execute('INSERT INTO orders(customer_name,contact,username,plan_id,amount,receipt,created_at) VALUES(?,?,?,?,?,?,?)', (name,contact,username,plan_id,plan['price'],stored,datetime.now(timezone.utc).isoformat()))
        order_id = cur.lastrowid
    flash(f'سفارش شما با کد پیگیری SVN-{order_id:06d} ثبت شد. پس از بررسی رسید، نتیجه اعلام می‌شود.','success')
    return redirect(url_for('home')+'#plans')

@app.route('/track', methods=['GET','POST'])
def track():
    order = None
    if request.method == 'POST':
        code = request.form.get('code','').strip().upper().replace('SVN-','')
        if code.isdigit():
            with db() as c: order = c.execute('SELECT o.id,o.status,o.created_at,o.note,p.title,o.subscription_url FROM orders o JOIN plans p ON p.id=o.plan_id WHERE o.id=?',(int(code),)).fetchone()
    return render_template('track.html', order=order)

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username','')
        password = request.form.get('password','')
        with db() as c: admin = c.execute('SELECT * FROM admins WHERE username=?',(username,)).fetchone()
        if admin and check_password_hash(admin['password_hash'], password):
            session.clear(); session['admin_id'] = admin['id']; session['csrf'] = secrets.token_urlsafe(24)
            return redirect(request.args.get('next') or url_for('dashboard'))
        flash('نام کاربری یا رمز عبور اشتباه است.','error')
    return render_template('login.html')

@app.route('/logout', methods=['POST'])
@admin_required
def logout(): session.clear(); return redirect(url_for('home'))

@app.route('/admin')
@admin_required
def dashboard():
    with db() as c:
        orders = c.execute('SELECT o.*,p.title plan_title FROM orders o JOIN plans p ON p.id=o.plan_id ORDER BY o.id DESC LIMIT 100').fetchall()
        stats = {'orders':c.execute('SELECT COUNT(*) n FROM orders').fetchone()['n'], 'pending':c.execute("SELECT COUNT(*) n FROM orders WHERE status='pending'").fetchone()['n'], 'sales':c.execute("SELECT COALESCE(SUM(amount),0) n FROM orders WHERE status='approved'").fetchone()['n']}
        plans = c.execute('SELECT * FROM plans ORDER BY id DESC').fetchall()
    return render_template('admin.html', orders=orders, stats=stats, plans=plans, card_number=setting('card_number'), card_holder=setting('card_holder'), gozarban_url=setting('gozarban_url'), auth_scheme=setting('auth_scheme'))

@app.route('/admin/order/<int:oid>/review', methods=['POST'])
@admin_required
def review_order(oid):
    action = request.form.get('action')
    with db() as c:
        order = c.execute('SELECT o.*,p.* FROM orders o JOIN plans p ON p.id=o.plan_id WHERE o.id=?',(oid,)).fetchone()
        if not order: abort(404)
        if order['status'] != 'pending': flash('این سفارش قبلاً بررسی شده است.','error'); return redirect(url_for('dashboard'))
        if action == 'reject':
            c.execute("UPDATE orders SET status='rejected',reviewed_at=?,note=? WHERE id=?",(datetime.now(timezone.utc).isoformat(),request.form.get('note','')[:250],oid))
            if order['receipt']:
                try: (UPLOADS / order['receipt']).unlink(missing_ok=True)
                except OSError: pass
            flash('سفارش رد شد و رسید آن حذف شد.','success'); return redirect(url_for('dashboard'))
        if action != 'approve': abort(400)
        # Mark processing before remote call to prevent duplicate subscription creation.
        c.execute("UPDATE orders SET status='processing' WHERE id=?",(oid,))
    try:
        payload = {'data_size_gb':str(order['data_size_gb']), 'expire_days':str(order['expire_days']), 'plan_id':int(order['remote_plan_id']), 'username':str(order['username'])}
        result = gozarban_request('POST','/api/user/subscription/create',json=payload)
        link, remote_id = extract_subscription(result)
        with db() as c:
            c.execute("UPDATE orders SET status='approved',remote_id=?,subscription_url=?,reviewed_at=? WHERE id=?",(remote_id,link,datetime.now(timezone.utc).isoformat(),oid))
        if order['receipt']:
            try: (UPLOADS / order['receipt']).unlink(missing_ok=True)
            except OSError: pass
        flash('پرداخت تأیید و درخواست ساخت اشتراک به گذربان ارسال شد.','success')
    except Exception as e:
        with db() as c: c.execute("UPDATE orders SET status='api_error',note=? WHERE id=?",(str(e)[:500],oid))
        flash('پرداخت تأیید شد اما ساخت اشتراک در گذربان خطا داد. جزئیات در سفارش ثبت شد؛ از تأیید مجدد خودداری کنید.','error')
    return redirect(url_for('dashboard'))

@app.route('/admin/receipt/<int:oid>')
@admin_required
def receipt(oid):
    with db() as c: row = c.execute('SELECT receipt FROM orders WHERE id=?',(oid,)).fetchone()
    if not row or not row['receipt']: abort(404)
    return send_from_directory(UPLOADS, row['receipt'], as_attachment=False)

@app.route('/admin/settings', methods=['POST'])
@admin_required
def save_settings():
    for k in ('site_name','card_number','card_holder','gozarban_url','auth_scheme'):
        set_setting(k, request.form.get(k,'').strip())
    token = request.form.get('gozarban_token','').strip()
    if token: set_setting('gozarban_token',token)
    flash('تنظیمات ذخیره شد. برای حفظ امنیت، توکن خالی را ارسال کنید تا مقدار قبلی حفظ شود.','success')
    return redirect(url_for('dashboard')+'#settings')

@app.route('/admin/test-api', methods=['POST'])
@admin_required
def test_api():
    try:
        profile = gozarban_request('GET','/api/user/profile')
        plans = gozarban_request('GET','/api/user/plans/active')
        flash('اتصال موفق بود. پروفایل دریافت شد و پلن‌های فعال خوانده شدند.','success')
        flash('پاسخ پلن‌ها: '+json.dumps(plans,ensure_ascii=False)[:700],'info')
    except Exception as e: flash('تست اتصال ناموفق: '+str(e),'error')
    return redirect(url_for('dashboard')+'#settings')

@app.route('/admin/plan', methods=['POST'])
@admin_required
def add_plan():
    try:
        title=request.form['title'].strip(); size=request.form['data_size_gb'].strip(); days=request.form['expire_days'].strip(); remote=int(request.form['remote_plan_id']); price=int(request.form['price'])
        if not title or float(size)<=0 or int(days)<=0 or remote<=0 or price<=0: raise ValueError()
        with db() as c: c.execute('INSERT INTO plans(title,data_size_gb,expire_days,remote_plan_id,price,description) VALUES(?,?,?,?,?,?)',(title,size,days,remote,price,request.form.get('description','')[:200]))
        flash('پلن اضافه شد.','success')
    except Exception: flash('اطلاعات پلن معتبر نیست.','error')
    return redirect(url_for('dashboard')+'#plans-admin')

@app.route('/admin/plan/<int:pid>/toggle', methods=['POST'])
@admin_required
def toggle_plan(pid):
    with db() as c: c.execute('UPDATE plans SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?',(pid,))
    return redirect(url_for('dashboard')+'#plans-admin')

@app.route('/admin/password', methods=['POST'])
@admin_required
def change_password():
    old=request.form.get('old_password',''); new=request.form.get('new_password',''); confirm=request.form.get('confirm_password','')
    with db() as c: admin=c.execute('SELECT * FROM admins WHERE id=?',(session['admin_id'],)).fetchone()
    if not check_password_hash(admin['password_hash'],old): flash('رمز فعلی اشتباه است.','error')
    elif len(new)<10: flash('رمز جدید باید حداقل ۱۰ کاراکتر باشد.','error')
    elif new!=confirm: flash('تکرار رمز جدید مطابقت ندارد.','error')
    else:
        with db() as c: c.execute('UPDATE admins SET password_hash=? WHERE id=?',(generate_password_hash(new),session['admin_id']))
        flash('رمز مدیر با موفقیت تغییر کرد.','success')
    return redirect(url_for('dashboard')+'#security')

@app.errorhandler(413)
def too_large(e): return 'حجم رسید حداکثر ۵ مگابایت است.',413

init_db()
if __name__ == '__main__': app.run(host='0.0.0.0', port=int(os.environ.get('PORT',5000)), debug=False)
