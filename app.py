from flask import Flask, render_template, request, redirect, session, url_for, flash
import os, json
from werkzeug.utils import secure_filename
from database.init_db import get_db, init_db
from utils.fraud_utils import check_fraud, check_product_fraud, check_identity_fraud
from utils.scam_utils import check_url, check_message, check_qr
from utils.deepfake_utils import analyze_image, analyze_voice, analyze_document, get_file_type, allowed_file

app = Flask(__name__)
app.secret_key = "cybershield_secret_2024"
UPLOAD_FOLDER = os.path.join('static','uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def login_required(f):
    from functools import wraps
    @wraps(f)
    def dec(*a,**k):
        if 'user_id' not in session: return redirect(url_for('login_page'))
        if session.get('role')=='admin': return redirect(url_for('admin_dashboard'))
        return f(*a,**k)
    return dec

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def dec(*a,**k):
        if 'user_id' not in session: return redirect(url_for('login_page'))
        if session.get('role')!='admin': return redirect(url_for('dashboard'))
        return f(*a,**k)
    return dec

# ── PUBLIC ──────────────────────────────────────────────────────────
@app.route('/')
def home():
    return render_template('home.html')

# ── AUTH ────────────────────────────────────────────────────────────
@app.route('/login', methods=['GET','POST'])
def login_page():
    if 'user_id' in session:
        return redirect(url_for('admin_dashboard') if session.get('role')=='admin' else url_for('dashboard'))
    if request.method=='POST':
        db=get_db()
        user=db.execute("SELECT * FROM users WHERE email=? AND password=?",(request.form['email'],request.form['password'])).fetchone()
        db.close()
        if user:
            session['user_id']=user['id']; session['user_name']=user['name']; session['role']=user['role']
            return redirect(url_for('admin_dashboard') if user['role']=='admin' else url_for('dashboard'))
        return render_template('index.html', error="Invalid email or password")
    return render_template('index.html')

@app.route('/register', methods=['POST'])
def register():
    try:
        db=get_db()
        db.execute("INSERT INTO users (name,email,password,role) VALUES (?,?,?,'user')",
            (request.form['name'],request.form['email'],request.form['password']))
        db.commit(); db.close()
        return render_template('index.html', success="Account created! Please login.")
    except:
        return render_template('index.html', error="Email already registered.")

@app.route('/logout')
def logout():
    session.clear(); return redirect(url_for('home'))

# ── USER DASHBOARD ──────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    db=get_db(); uid=session['user_id']
    fraud_count   =db.execute("SELECT COUNT(*) FROM fraud_logs WHERE user_id=?",(uid,)).fetchone()[0]
    scam_count    =db.execute("SELECT COUNT(*) FROM scam_logs WHERE user_id=?",(uid,)).fetchone()[0]
    deepfake_count=db.execute("SELECT COUNT(*) FROM deepfake_logs WHERE user_id=?",(uid,)).fetchone()[0]
    product_count =db.execute("SELECT COUNT(*) FROM product_logs WHERE user_id=?",(uid,)).fetchone()[0]
    recent=[dict(r) for r in db.execute(
        "SELECT 'Fraud' as type,result,created_at FROM fraud_logs WHERE user_id=? "
        "UNION ALL SELECT 'Scam',result,created_at FROM scam_logs WHERE user_id=? "
        "UNION ALL SELECT 'Deepfake',result,created_at FROM deepfake_logs WHERE user_id=? "
        "ORDER BY created_at DESC LIMIT 6",(uid,uid,uid)).fetchall()]
    # User's own reports with status
    my_reports=[dict(r) for r in db.execute(
        "SELECT id,report_type,status,admin_note,created_at FROM reports WHERE user_id=? ORDER BY created_at DESC LIMIT 5",(uid,)).fetchall()]
    db.close()
    return render_template('dashboard.html', fraud_count=fraud_count, scam_count=scam_count,
        deepfake_count=deepfake_count, product_count=product_count, recent=recent, my_reports=my_reports)

# ── FRAUD ───────────────────────────────────────────────────────────
@app.route('/fraud', methods=['GET','POST'])
@login_required
def fraud():
    result=risk=reasons=fraud_type=ref=None
    if request.method=='POST':
        fraud_type=request.form.get('fraud_type','transaction')
        if fraud_type=='transaction':
            result,risk,reasons,ref=check_fraud(
                request.form['amount'],request.form['location'],
                request.form['time_hour'],request.form['device'])
            db=get_db()
            db.execute("INSERT INTO fraud_logs (user_id,ref_number,amount,location,time_hour,device,result,risk_score,reasons) VALUES (?,?,?,?,?,?,?,?,?)",
                (session['user_id'],ref,request.form['amount'],request.form['location'],
                 request.form['time_hour'],request.form['device'],result,risk,json.dumps(reasons)))
            db.commit(); db.close()
        elif fraud_type=='product':
            result,risk,reasons=check_product_fraud(
                request.form['product_name'],request.form['listed_price'],
                request.form['expected_price'],request.form['seller_rating'],request.form['seller_name'])
            db=get_db()
            db.execute("INSERT INTO product_logs (user_id,product_name,listed_price,expected_price,seller_name,seller_rating,result,risk_score,reasons) VALUES (?,?,?,?,?,?,?,?,?)",
                (session['user_id'],request.form['product_name'],request.form['listed_price'],
                 request.form['expected_price'],request.form['seller_name'],request.form['seller_rating'],result,risk,json.dumps(reasons)))
            db.commit(); db.close()
        elif fraud_type=='identity':
            result,risk,reasons=check_identity_fraud(
                request.form['login_attempts'],request.form['new_device'],
                request.form['location_change'],request.form['unusual_time'])
            db=get_db()
            db.execute("INSERT INTO identity_logs (user_id,login_attempts,new_device,location_change,unusual_time,result,risk_score,reasons) VALUES (?,?,?,?,?,?,?,?)",
                (session['user_id'],request.form['login_attempts'],request.form['new_device'],
                 request.form['location_change'],request.form['unusual_time'],result,risk,json.dumps(reasons)))
            db.commit(); db.close()
    return render_template('fraud.html',result=result,risk=risk,reasons=reasons,fraud_type=fraud_type,ref=ref)

# ── SCAM ────────────────────────────────────────────────────────────
@app.route('/scam', methods=['GET','POST'])
@login_required
def scam():
    result=risk=reasons=scam_type=None
    if request.method=='POST':
        scam_type=request.form.get('scam_type','url')
        inp=request.form.get('input_data','').strip()
        if scam_type=='url':     result,risk,reasons=check_url(inp)
        elif scam_type=='message': result,risk,reasons=check_message(inp)
        elif scam_type=='qr':    result,risk,reasons=check_qr(inp)
        db=get_db()
        db.execute("INSERT INTO scam_logs (user_id,input_type,input_data,result,risk_score,reasons) VALUES (?,?,?,?,?,?)",
            (session['user_id'],scam_type,inp,result,risk,json.dumps(reasons)))
        db.commit(); db.close()
    return render_template('scam.html',result=result,risk=risk,reasons=reasons,scam_type=scam_type)

# ── DEEPFAKE ────────────────────────────────────────────────────────
@app.route('/deepfake', methods=['GET','POST'])
@login_required
def deepfake():
    result=confidence=reasons=file_type=detail=None; error=None
    if request.method=='POST':
        detect_type=request.form.get('detect_type','image')
        if 'file' not in request.files or request.files['file'].filename=='':
            error="Please select a file to upload"
        else:
            file=request.files['file']
            if allowed_file(file.filename, detect_type):
                filename=secure_filename(file.filename)
                filepath=os.path.join(app.config['UPLOAD_FOLDER'],filename)
                file.save(filepath)
                file_type=get_file_type(filename)
                if detect_type=='image':    result,confidence,detail,reasons=analyze_image(filepath,filename)
                elif detect_type=='voice':  result,confidence,detail,reasons=analyze_voice(filepath,filename)
                elif detect_type=='document': result,confidence,detail,reasons=analyze_document(filepath,filename)
                db=get_db()
                db.execute("INSERT INTO deepfake_logs (user_id,file_name,file_type,result,confidence,detail) VALUES (?,?,?,?,?,?)",
                    (session['user_id'],filename,detect_type,result,confidence,detail))
                db.commit(); db.close()
            else:
                error=f"Invalid file type. For {detect_type} detection, upload the correct format."
    return render_template('deepfake.html',result=result,confidence=confidence,
        reasons=reasons,file_type=file_type,detail=detail,error=error)

# ── REPORT ──────────────────────────────────────────────────────────
@app.route('/report', methods=['GET','POST'])
@login_required
def report():
    success=None
    if request.method=='POST':
        file_path=''
        if 'file' in request.files:
            f=request.files['file']
            if f.filename:
                fname=secure_filename(f.filename)
                fpath=os.path.join(app.config['UPLOAD_FOLDER'],fname)
                f.save(fpath); file_path=fpath
        db=get_db()
        db.execute("INSERT INTO reports (user_id,report_type,description,file_path) VALUES (?,?,?,?)",
            (session['user_id'],request.form['report_type'],request.form['description'],file_path))
        db.commit(); db.close()
        success="Report submitted successfully! Track status in your Dashboard."
    return render_template('report.html',success=success)

# ── CYBER HELP ──────────────────────────────────────────────────────
@app.route('/cyber_help', methods=['GET','POST'])
@login_required
def cyber_help():
    contact=None
    db=get_db()
    cities=[r['city'] for r in db.execute("SELECT city FROM cyber_contacts ORDER BY city").fetchall()]
    if request.method=='POST':
        contact=db.execute("SELECT * FROM cyber_contacts WHERE city=?",(request.form['city'],)).fetchone()
    db.close()
    return render_template('cyber_help.html',contact=contact,cities=cities)

# ── HISTORY ─────────────────────────────────────────────────────────
@app.route('/history')
@login_required
def history():
    db=get_db(); uid=session['user_id']
    fraud_logs   =[dict(r) for r in db.execute("SELECT * FROM fraud_logs WHERE user_id=? ORDER BY created_at DESC LIMIT 20",(uid,)).fetchall()]
    scam_logs    =[dict(r) for r in db.execute("SELECT * FROM scam_logs WHERE user_id=? ORDER BY created_at DESC LIMIT 20",(uid,)).fetchall()]
    deepfake_logs=[dict(r) for r in db.execute("SELECT * FROM deepfake_logs WHERE user_id=? ORDER BY created_at DESC LIMIT 20",(uid,)).fetchall()]
    my_reports   =[dict(r) for r in db.execute("SELECT * FROM reports WHERE user_id=? ORDER BY created_at DESC",(uid,)).fetchall()]
    db.close()
    return render_template('history.html',fraud_logs=fraud_logs,scam_logs=scam_logs,
        deepfake_logs=deepfake_logs,my_reports=my_reports)

# ── ADMIN ───────────────────────────────────────────────────────────
@app.route('/admin')
@admin_required
def admin_dashboard():
    db=get_db()
    stats=dict(
        users   =db.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0],
        fraud   =db.execute("SELECT COUNT(*) FROM fraud_logs").fetchone()[0],
        scam    =db.execute("SELECT COUNT(*) FROM scam_logs").fetchone()[0],
        deepfake=db.execute("SELECT COUNT(*) FROM deepfake_logs").fetchone()[0],
        reports =db.execute("SELECT COUNT(*) FROM reports").fetchone()[0],
        pending =db.execute("SELECT COUNT(*) FROM reports WHERE status='Pending'").fetchone()[0],
    )
    reports=[dict(r) for r in db.execute(
        "SELECT r.*,u.name,u.email FROM reports r JOIN users u ON r.user_id=u.id ORDER BY r.created_at DESC LIMIT 10").fetchall()]
    db.close()
    return render_template('admin_dashboard.html',stats=stats,reports=reports)

@app.route('/admin/users')
@admin_required
def admin_users():
    db=get_db()
    users=[dict(r) for r in db.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()]
    db.close()
    return render_template('admin_users.html',users=users)

@app.route('/admin/delete_user/<int:uid>')
@admin_required
def admin_delete_user(uid):
    db=get_db()
    db.execute("DELETE FROM users WHERE id=? AND role!='admin'",(uid,))
    db.commit(); db.close()
    return redirect(url_for('admin_users'))

@app.route('/admin/reports')
@admin_required
def admin_reports():
    db=get_db()
    reports=[dict(r) for r in db.execute(
        "SELECT r.*,u.name,u.email FROM reports r JOIN users u ON r.user_id=u.id ORDER BY r.created_at DESC").fetchall()]
    db.close()
    return render_template('admin_reports.html',reports=reports)

@app.route('/admin/update_report/<int:rid>/<status>', methods=['GET','POST'])
@admin_required
def update_report(rid,status):
    note=request.form.get('admin_note','') if request.method=='POST' else ''
    db=get_db()
    db.execute("UPDATE reports SET status=?,admin_note=? WHERE id=?",(status,note,rid))
    db.commit(); db.close()
    return redirect(url_for('admin_reports'))

@app.route('/admin/logs')
@admin_required
def admin_logs():
    db=get_db()
    fraud_logs=[dict(r) for r in db.execute(
        "SELECT f.*,u.name FROM fraud_logs f JOIN users u ON f.user_id=u.id ORDER BY f.created_at DESC LIMIT 30").fetchall()]
    scam_logs=[dict(r) for r in db.execute(
        "SELECT s.*,u.name FROM scam_logs s JOIN users u ON s.user_id=u.id ORDER BY s.created_at DESC LIMIT 30").fetchall()]
    deepfake_logs=[dict(r) for r in db.execute(
        "SELECT d.*,u.name FROM deepfake_logs d JOIN users u ON d.user_id=u.id ORDER BY d.created_at DESC LIMIT 30").fetchall()]
    db.close()
    return render_template('admin_logs.html',fraud_logs=fraud_logs,scam_logs=scam_logs,deepfake_logs=deepfake_logs)

if __name__=='__main__':
    init_db(); app.run(debug=True)
