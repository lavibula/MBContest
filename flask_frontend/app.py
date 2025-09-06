from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, Response
import requests
import os
from functools import wraps
from datetime import datetime
from werkzeug.utils import secure_filename
import json

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'your-secret-key-change-in-production')

# Backend API configuration
BACKEND_URL = os.getenv('BACKEND_URL', 'http://backend:8000')
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'pdf', 'docx'}

# Login required decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'access_token' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB max file size

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_auth_headers():
    """Get authentication headers from session"""
    token = session.get('access_token')
    if token:
        return {'Authorization': f'Bearer {token}'}
    return {}

def api_request(method, endpoint, **kwargs):
    """Make API request to backend"""
    url = f"{BACKEND_URL}{endpoint}"
    headers = get_auth_headers()
    if 'headers' in kwargs:
        headers.update(kwargs['headers'])
    kwargs['headers'] = headers
    
    try:
        response = requests.request(method, url, **kwargs)
        return response
    except requests.exceptions.RequestException as e:
        print(f"API request failed: {e}")
        return None

@app.route('/')
def index():
    if 'access_token' not in session:
        return redirect(url_for('login'))
    return redirect(url_for('dashboard'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        
        response = api_request('POST', '/token', data={
            'username': email,
            'password': password
        })
        
        if response and response.status_code == 200:
            token_data = response.json()
            session['access_token'] = token_data['access_token']
            session['user_email'] = email
            flash('Đăng nhập thành công!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Email hoặc mật khẩu không đúng!', 'error')
    
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        full_name = request.form['full_name']
        
        response = api_request('POST', '/register', json={
            'email': email,
            'password': password,
            'full_name': full_name
        })
        
        if response and response.status_code == 200:
            flash('Đăng ký thành công! Vui lòng đăng nhập.', 'success')
            return redirect(url_for('login'))
        else:
            flash('Đăng ký thất bại! Email có thể đã tồn tại.', 'error')
    
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Đã đăng xuất thành công!', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    if 'access_token' not in session:
        return redirect(url_for('login'))
    
    # Get user info
    user_response = api_request('GET', '/users/me')
    if not user_response or user_response.status_code != 200:
        return redirect(url_for('logout'))
    
    user = user_response.json()
    
    # Get documents
    docs_response = api_request('GET', '/documents')
    documents = docs_response.json() if docs_response and docs_response.status_code == 200 else []
    
    # Calculate statistics
    total_docs = len(documents)
    sensitive_docs = len([d for d in documents if d.get('has_sensitive_data')])
    processing_docs = len([d for d in documents if d.get('status') == 'processing'])
    
    stats = {
        'total_documents': total_docs,
        'sensitive_documents': sensitive_docs,
        'processing_documents': processing_docs,
        'safe_documents': total_docs - sensitive_docs
    }
    
    return render_template('dashboard.html', user=user, documents=documents, stats=stats)

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if 'access_token' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        if 'files' not in request.files:
            flash('Không có file nào được chọn!', 'error')
            return redirect(request.url)
        
        files = request.files.getlist('files')
        uploaded_files = []
        
        for file in files:
            if file and file.filename and allowed_file(file.filename):
                filename = secure_filename(file.filename)
                
                # Upload to backend
                files_data = {'file': (filename, file.stream, file.content_type)}
                response = api_request('POST', '/documents/upload', files=files_data)
                
                if response and response.status_code == 200:
                    uploaded_files.append(filename)
                else:
                    flash(f'Lỗi khi tải lên file {filename}', 'error')
            else:
                flash(f'File {file.filename} không được hỗ trợ!', 'error')
        
        if uploaded_files:
            flash(f'Đã tải lên thành công {len(uploaded_files)} file!', 'success')
        
        return redirect(url_for('dashboard'))
    
    return render_template('upload.html')

@app.route('/documents')
@login_required
def documents():
    # Get user's documents from backend
    headers = {'Authorization': f'Bearer {session["access_token"]}'}
    response = requests.get(f'{BACKEND_URL}/documents/', headers=headers)
    
    if response.status_code == 200:
        documents = response.json()
        return render_template('documents.html', documents=documents)
    else:
        flash('Không thể tải danh sách tài liệu', 'error')
        return redirect(url_for('dashboard'))

@app.route('/documents/<document_id>')
@login_required
def document_view(document_id):
    # Get document details from backend
    headers = {'Authorization': f'Bearer {session["access_token"]}'}
    
    # Get document info
    doc_response = requests.get(f'{BACKEND_URL}/documents/{document_id}', headers=headers)
    if doc_response.status_code != 200:
        flash('Không tìm thấy tài liệu', 'error')
        return redirect(url_for('documents'))
    
    document = doc_response.json()
    
    # Get sensitive data findings
    sensitive_data = []
    if document.get('scan_completed'):
        findings_response = requests.get(f'{BACKEND_URL}/documents/{document_id}/sensitive-data', headers=headers)
        if findings_response.status_code == 200:
            sensitive_data = findings_response.json()
    
    return render_template('document_view.html', document=document, sensitive_data=sensitive_data)

@app.route('/documents/<document_id>/highlights')
@login_required
def document_highlights(document_id):
    # Get document with highlights from backend
    headers = {'Authorization': f'Bearer {session["access_token"]}'}
    response = requests.get(f'{BACKEND_URL}/documents/{document_id}/view', headers=headers)
    
    if response.status_code == 200:
        document_data = response.json()
        return render_template('document_highlights.html', 
                             document_data=document_data, 
                             document_id=document_id)
    else:
        flash('Không thể tải tài liệu với highlights', 'error')
        return redirect(url_for('document_view', document_id=document_id))

@app.route('/documents/<document_id>/download')
@login_required
def download_document(document_id):
    # Proxy download request to backend
    headers = {'Authorization': f'Bearer {session["access_token"]}'}
    response = requests.get(f'{BACKEND_URL}/documents/{document_id}/download', headers=headers, stream=True)
    
    if response.status_code == 200:
        # Get filename from response headers or use default
        filename = response.headers.get('Content-Disposition', f'document_{document_id}')
        if 'filename=' in filename:
            filename = filename.split('filename=')[1].strip('"')
        else:
            filename = f'document_{document_id}'
        
        return Response(
            response.iter_content(chunk_size=8192),
            content_type=response.headers.get('Content-Type', 'application/octet-stream'),
            headers={'Content-Disposition': f'attachment; filename="{filename}"'}
        )
    else:
        flash('Không thể tải xuống tài liệu', 'error')
        return redirect(url_for('document_view', document_id=document_id))

@app.route('/admin')
def admin_panel():
    if 'access_token' not in session:
        return redirect(url_for('login'))
    
    # Check if user is admin
    headers = {'Authorization': f'Bearer {session["access_token"]}'}
    user_response = requests.get(f'{BACKEND_URL}/users/me', headers=headers)
    if user_response.status_code != 200:
        return redirect(url_for('logout'))
    
    user = user_response.json()
    if not user.get('is_admin'):
        flash('Bạn không có quyền truy cập trang admin', 'error')
        return redirect(url_for('dashboard'))
    
    # Get admin statistics
    stats_response = requests.get(f'{BACKEND_URL}/admin/stats', headers=headers)
    stats = stats_response.json() if stats_response.status_code == 200 else {}
    
    # Get recent documents
    docs_response = requests.get(f'{BACKEND_URL}/admin/documents', headers=headers)
    documents = docs_response.json() if docs_response.status_code == 200 else []
    
    # Get users
    users_response = requests.get(f'{BACKEND_URL}/admin/users', headers=headers)
    users = users_response.json() if users_response.status_code == 200 else []
    
    return render_template('admin.html', stats=stats, documents=documents, users=users)

# Template filters
@app.template_filter('filesize')
def filesize_filter(size):
    """Convert bytes to human readable format"""
    if size < 1024:
        return f"{size} B"
    elif size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    elif size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    else:
        return f"{size / (1024 * 1024 * 1024):.1f} GB"

@app.template_filter('datetime')
def datetime_filter(dt_str):
    """Format datetime string"""
    try:
        if isinstance(dt_str, str):
            dt = datetime.fromisoformat(dt_str.replace('Z', '+00:00'))
        else:
            dt = dt_str
        return dt.strftime('%d/%m/%Y %H:%M')
    except:
        return dt_str

@app.template_filter('data_type_label')
def data_type_label_filter(data_type):
    """Convert data type to Vietnamese label"""
    labels = {
        'cmnd': 'CMND',
        'cccd': 'CCCD', 
        'passport': 'Hộ chiếu',
        'bank_account': 'Tài khoản ngân hàng',
        'phone': 'Số điện thoại',
        'email': 'Email',
        'personal_tax_code': 'MST cá nhân',
        'organization_tax_code': 'MST tổ chức',
        'social_insurance': 'BHXH',
        'health_insurance': 'BHYT',
        'driving_license': 'GPLX',
        'license_plate': 'Biển số xe',
        'salary_bonus': 'Lương thưởng',
        'card_number': 'Số thẻ',
        'secret_key': 'Secret Key',
        'api_key': 'API Key',
        'access_token': 'Access Token',
        'session_token': 'Session Token',
        'password': 'Mật khẩu'
    }
    return labels.get(data_type, data_type)

if __name__ == '__main__':
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    app.run(host='0.0.0.0', port=5000, debug=True)
