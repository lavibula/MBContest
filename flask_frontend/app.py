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
    print(f"Login route called with method: {request.method}")
    
    if request.method == 'POST':
        print("Processing POST request for login")
        email = request.form['email']
        password = request.form['password']
        
        print(f"Login attempt for email: {email}")
        
        # Send data in the correct format for OAuth2PasswordRequestForm
        response = api_request('POST', '/token', data={
            'username': email,
            'password': password,
            'grant_type': 'password'
        }, headers={'Content-Type': 'application/x-www-form-urlencoded'})
        
        print(f"Token response status: {response.status_code if response else 'No response'}")
        if response:
            print(f"Token response: {response.text}")
        
        if response and response.status_code == 200:
            print("Token received successfully")
            token_data = response.json()
            session['access_token'] = token_data['access_token']
            session['user_email'] = email
            
            print("Verifying token by getting user info...")
            # Verify token works by getting user info
            user_response = api_request('GET', '/users/me')
            print(f"User info response status: {user_response.status_code if user_response else 'No response'}")
            if user_response:
                print(f"User info response: {user_response.text}")
            
            if user_response and user_response.status_code == 200:
                user_data = user_response.json()
                session['user_full_name'] = user_data.get('full_name', email)
                print(f"Login successful for user: {user_data.get('full_name', email)}")
                print("Redirecting to dashboard...")
                flash('Đăng nhập thành công!', 'success')
                return redirect(url_for('dashboard'))
            else:
                print("Token verification failed, clearing session")
                session.clear()
                flash('Lỗi xác thực token!', 'error')
        else:
            print(f"Login failed with status: {response.status_code if response else 'No response'}")
            error_detail = "Email hoặc mật khẩu không đúng!"
            if response:
                try:
                    error_data = response.json()
                    error_detail = error_data.get('detail', error_detail)
                    print(f"Login error details: {error_detail}")
                except:
                    pass
            flash(error_detail, 'error')
    else:
        print("Showing login form (GET request)")
    
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    print(f"Register route called with method: {request.method}")
    
    if request.method == 'POST':
        print("Processing POST request for registration")
        email = request.form['email']
        password = request.form['password']
        full_name = request.form['full_name']
        
        print(f"Registration data: email={email}, full_name={full_name}")
        
        response = api_request('POST', '/register', json={
            'email': email,
            'password': password,
            'full_name': full_name
        })
        
        print(f"Register response status: {response.status_code if response else 'No response'}")
        if response:
            print(f"Register response: {response.text}")
        
        if response and response.status_code == 200:
            print("Registration successful, redirecting to login")
            flash('Đăng ký thành công! Vui lòng đăng nhập.', 'success')
            return redirect(url_for('login'))
        elif response and response.status_code == 400:
            try:
                error_data = response.json()
                error_detail = error_data.get('detail', 'Email có thể đã tồn tại.')
                print(f"400 Error details: {error_detail}")
            except:
                error_detail = 'Email có thể đã tồn tại.'
            flash(f'Đăng ký thất bại! {error_detail}', 'error')
        else:
            print(f"Unexpected response status: {response.status_code if response else 'No response'}")
            if response:
                try:
                    error_data = response.json()
                    error_detail = error_data.get('detail', 'Lỗi không xác định.')
                    print(f"Error response: {error_detail}")
                except:
                    error_detail = f'Lỗi HTTP {response.status_code}'
                flash(f'Đăng ký thất bại! {error_detail}', 'error')
            else:
                flash('Đăng ký thất bại! Không thể kết nối đến server.', 'error')
    else:
        print("Showing registration form (GET request)")
    
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Đã đăng xuất thành công!', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    # Get user info
    user_response = api_request('GET', '/users/me')
    if not user_response or user_response.status_code != 200:
        print(f"Failed to get user info: {user_response.status_code if user_response else 'No response'}")
        if user_response:
            print(f"Response: {user_response.text}")
        session.clear()
        flash('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.', 'warning')
        return redirect(url_for('login'))
    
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
    print(f"Upload route called with method: {request.method}")
    
    if 'access_token' not in session:
        print("No access token, redirecting to login")
        if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
            return jsonify({'success': False, 'message': 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.'}), 401
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        print("Processing POST request for file upload")
        print(f"Request files: {list(request.files.keys())}")
        print(f"Request form: {list(request.form.keys())}")
        
        # Check if it's an AJAX request
        is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        
        if 'files' not in request.files:
            print("ERROR: No 'files' key in request.files")
            error_msg = 'Không có file nào được chọn!'
            if is_ajax:
                return jsonify({'success': False, 'message': error_msg})
            flash(error_msg, 'error')
            return redirect(request.url)
        
        files = request.files.getlist('files')
        print(f"Number of files received: {len(files)}")
        
        if not files or all(not f.filename for f in files):
            error_msg = 'Vui lòng chọn ít nhất một file để tải lên!'
            if is_ajax:
                return jsonify({'success': False, 'message': error_msg})
            flash(error_msg, 'error')
            return redirect(request.url)
        
        uploaded_files = []
        failed_files = []
        
        for i, file in enumerate(files):
            print(f"Processing file {i+1}: {file.filename if file else 'None'}")
            
            if not file or not file.filename:
                print(f"File {i+1} is None or has no filename")
                continue
                
            # Validate file type
            if not allowed_file(file.filename):
                error_msg = f'File {file.filename} có định dạng không được hỗ trợ. Chỉ chấp nhận PDF và DOCX.'
                print(f"File type validation failed: {error_msg}")
                failed_files.append(error_msg)
                continue
            
            # Validate file size (additional check)
            file.seek(0, 2)  # Seek to end
            file_size = file.tell()
            file.seek(0)  # Reset to beginning
            
            if file_size > 50 * 1024 * 1024:  # 50MB
                error_msg = f'File {file.filename} vượt quá giới hạn 50MB ({file_size / (1024*1024):.1f}MB).'
                print(f"File size validation failed: {error_msg}")
                failed_files.append(error_msg)
                continue
                
            if file_size == 0:
                error_msg = f'File {file.filename} rỗng không được phép.'
                print(f"Empty file validation failed: {error_msg}")
                failed_files.append(error_msg)
                continue
            
            filename = secure_filename(file.filename)
            print(f"Secure filename: {filename}")
            print(f"File content type: {file.content_type}")
            print(f"File size: {file_size} bytes")
            
            # Reset file stream position
            file.stream.seek(0)
            
            try:
                # Upload to backend
                files_data = {'file': (filename, file.stream, file.content_type)}
                print(f"Sending file to backend: {filename}")
                response = api_request('POST', '/documents/upload', files=files_data)
                
                print(f"Backend response status: {response.status_code if response else 'No response'}")
                if response:
                    print(f"Backend response: {response.text}")
                
                if response and response.status_code == 200:
                    uploaded_files.append(filename)
                    print(f"File uploaded successfully: {filename}")
                else:
                    error_msg = f'Lỗi khi tải lên file {filename}'
                    if response:
                        try:
                            error_data = response.json()
                            error_detail = error_data.get('detail', 'Unknown error')
                            error_msg += f': {error_detail}'
                        except:
                            error_msg += f' (HTTP {response.status_code})'
                    print(f"Upload failed: {error_msg}")
                    failed_files.append(error_msg)
                    
            except Exception as e:
                error_msg = f'Lỗi khi xử lý file {filename}: {str(e)}'
                print(f"Exception during upload: {error_msg}")
                failed_files.append(error_msg)
        
        # Prepare response
        if is_ajax:
            if uploaded_files and not failed_files:
                return jsonify({
                    'success': True, 
                    'message': f'Tải lên thành công {len(uploaded_files)} file! Tài liệu đã được thêm vào hàng đợi rà quét.',
                    'uploaded_count': len(uploaded_files),
                    'uploaded_files': uploaded_files
                })
            elif uploaded_files and failed_files:
                return jsonify({
                    'success': True,
                    'message': f'Tải lên thành công {len(uploaded_files)} file. {len(failed_files)} file thất bại.',
                    'uploaded_count': len(uploaded_files),
                    'uploaded_files': uploaded_files,
                    'failed_files': failed_files
                })
            else:
                return jsonify({
                    'success': False,
                    'message': 'Không có file nào được tải lên thành công.',
                    'failed_files': failed_files
                })
        else:
            # Traditional form submission
            if uploaded_files:
                success_msg = f'Đã tải lên thành công {len(uploaded_files)} file!'
                print(f"Upload success: {success_msg}")
                flash(success_msg, 'success')
            
            for error in failed_files:
                flash(error, 'error')
                
            if not uploaded_files:
                print("No files were uploaded successfully")
            
            return redirect(url_for('dashboard'))
    else:
        print("Showing upload form (GET request)")
    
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
