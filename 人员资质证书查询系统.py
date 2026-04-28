from flask import Flask, render_template, request, send_file, redirect, url_for, jsonify, session, make_response
import pandas as pd
import os
import sqlite3
from io import BytesIO
import threading
import time
import uuid
import bcrypt
import re
from datetime import datetime, timedelta

# 设置matplotlib使用非GUI后端，避免引入PyQt5
import matplotlib
matplotlib.use('Agg')

app = Flask(__name__)
# 设置会话密钥
app.secret_key = 'admin'  # 用于加密会话数据

# 数据库文件路径
DB_FILE = '人员资质证书.db'

# 文件上传配置
UPLOAD_FOLDER = './uploads'
ALLOWED_EXTENSIONS = {'xlsx', 'xls'}
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB

# 确保上传目录存在
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

# 全局数据库连接和线程锁
import threading

# 全局线程锁，确保数据库操作的线程安全
db_lock = threading.RLock()

# 创建用户表函数
def create_user_table():
    """
    创建用户表，用于存储登录用户信息
    """
    with db_lock:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        # 创建用户表
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT UNIQUE,
            phone TEXT UNIQUE,
            user_type TEXT DEFAULT 'user',
            department TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            login_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP
        )
        ''')
        
        # 检查并添加缺失的字段
        try:
            # 检查user_type字段是否存在
            cursor.execute("PRAGMA table_info(users)")
            columns = [col[1] for col in cursor.fetchall()]
            
            if 'user_type' not in columns:
                cursor.execute("ALTER TABLE users ADD COLUMN user_type TEXT DEFAULT 'user'")
            
            if 'department' not in columns:
                cursor.execute("ALTER TABLE users ADD COLUMN department TEXT NOT NULL DEFAULT '未知部门'")
        except Exception as e:
            print(f"添加字段时出错: {e}")
        
        # 添加索引以优化查询
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_phone ON users(phone)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_user_type ON users(user_type)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_users_department ON users(department)')
        
        conn.commit()
        conn.close()

# 初始化用户表
create_user_table()

# 为证书表添加索引的函数
def add_certificate_indexes():
    """
    为证书表添加索引，优化查询性能
    """
    with db_lock:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        try:
            # 添加证书名称索引，用于筛选查询
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_certificate_name ON "人员、资质证书台账"("证书名称")')
            # 添加管理部门索引，用于排序
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_management_dept ON "人员、资质证书台账"("管理部门")')
            # 添加姓名索引，用于详情查询
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_person_name ON "人员、资质证书台账"("所属人员.姓名")')
            # 添加专业索引，用于多证书筛选
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_profession ON "人员、资质证书台账"("专业")')
            conn.commit()
            print("证书表索引添加成功")
        except Exception as e:
            print(f"添加索引时出错: {e}")
        finally:
            conn.close()

# 初始化证书表索引
add_certificate_indexes()

# 密码哈希函数
def hash_password(password):
    """
    对密码进行哈希处理
    """
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

# 密码验证函数
def verify_password(hashed_password, password):
    """
    验证密码是否匹配
    """
    return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))

# 获取用户信息函数
def get_user_by_identity(identity):
    """
    通过用户名、邮箱或手机号获取用户信息
    """
    with db_lock:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        cursor.execute('''
        SELECT * FROM users WHERE username = ? OR email = ? OR phone = ?
        ''', (identity, identity, identity))
        
        user = cursor.fetchone()
        conn.close()
        
        if user:
            return {
                'id': user[0],
                'username': user[1],
                'password': user[2],
                'email': user[3],
                'phone': user[4],
                'created_at': user[5],
                'updated_at': user[6],
                'last_login': user[7],
                'login_attempts': user[8],
                'locked_until': user[9],
                'user_type': user[10],
                'department': user[11]
            }
        return None

# 更新用户登录尝试次数
def update_login_attempts(user_id, attempts, locked_until=None):
    """
    更新用户登录尝试次数和锁定时间
    """
    with db_lock:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        cursor.execute('''
        UPDATE users SET login_attempts = ?, locked_until = ? WHERE id = ?
        ''', (attempts, locked_until, user_id))
        
        conn.commit()
        conn.close()

# 更新用户最后登录时间
def update_last_login(user_id):
    """
    更新用户最后登录时间
    """
    with db_lock:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        cursor.execute('''
        UPDATE users SET last_login = CURRENT_TIMESTAMP, login_attempts = 0 WHERE id = ?
        ''', (user_id,))
        
        conn.commit()
        conn.close()

# 登录状态检查装饰器
def login_required(f):
    """
    检查用户是否已登录的装饰器
    """
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

# 转换任务状态跟踪
conversion_tasks = {}

# 服务器端筛选结果存储
filtered_results = {}

# 允许的文件扩展名检查
def allowed_file(filename):
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

# Excel转SQLite功能
def excel_to_sqlite(excel_path, db_path=None):
    """
    将Excel文件转换为SQLite数据库
    :param excel_path: Excel文件路径
    :param db_path: 生成的DB文件路径（默认与Excel同目录、同名）
    """
    # 处理默认DB路径
    if not db_path:
        excel_dir = os.path.dirname(excel_path)
        excel_name = os.path.splitext(os.path.basename(excel_path))[0]
        db_path = os.path.join(excel_dir, f"{excel_name}.db")
    
    try:
        # 1. 读取Excel文件（自动适配.xlsx和.xls）
        # 注意：xlrd 2.0+只支持.xls文件，这里使用pandas默认引擎，会根据文件扩展名自动选择合适的引擎
        df = pd.read_excel(excel_path)
        
        # 2. 连接SQLite数据库（不存在则自动创建）
        with db_lock:
            conn = sqlite3.connect(db_path)
            # 启用WAL模式
            conn.execute("PRAGMA journal_mode=WAL;")
            cursor = conn.cursor()
            
            # 3. 将Excel数据写入SQLite表（表名固定为'人员、资质证书台账'，存在则覆盖）
            table_name = '人员、资质证书台账'
            df.to_sql(
                name=table_name,
                con=conn,
                if_exists="replace",  # 存在则替换
                index=False  # 不将pandas的索引列写入数据库
            )
            
            # 4. 提交事务并关闭连接
            conn.commit()
            conn.close()
        
        return True, db_path
    
    except Exception as e:
        return False, str(e)

# 异步转换函数
def async_convert(task_id, excel_path, original_filename):
    """
    异步执行Excel到SQLite的转换
    """
    try:
        # 更新任务状态为转换中
        conversion_tasks[task_id] = {
            'status': 'converting',
            'progress': 30,
            'message': '正在读取Excel文件...',
            'start_time': time.time()
        }
        
        # 提取文件名（不含扩展名）
        excel_name = os.path.splitext(original_filename)[0]
        
        # 检查是否已存在同名.db文件
        temp_db_path = f'./{excel_name}.db'
        existing_db = os.path.exists(temp_db_path)
        
        # 如果存在同名.db文件，直接使用
        if existing_db and os.path.exists(temp_db_path):
            conversion_tasks[task_id] = {
                'status': 'completed',
                'progress': 100,
                'message': '已存在同名数据库文件，直接使用',
                'db_path': temp_db_path,
                'end_time': time.time()
            }
            return
        
        # 更新任务状态
        conversion_tasks[task_id]['progress'] = 50
        conversion_tasks[task_id]['message'] = '正在转换数据...'
        
        # 执行转换
        success, result = excel_to_sqlite(excel_path, temp_db_path)
        
        if success:
            # 更新任务状态
            conversion_tasks[task_id]['progress'] = 80
            conversion_tasks[task_id]['message'] = '转换成功，正在更新系统数据库...'
            
            # 删除原有的DB文件（如果存在）
            if os.path.exists(DB_FILE):
                os.remove(DB_FILE)
            
            # 将新生成的DB文件重命名为系统默认DB文件名
            os.rename(temp_db_path, DB_FILE)
            
            # 更新任务状态
            conversion_tasks[task_id] = {
                'status': 'completed',
                'progress': 100,
                'message': '转换成功，数据库已更新',
                'db_path': DB_FILE,
                'end_time': time.time()
            }
        else:
            # 更新任务状态为失败
            conversion_tasks[task_id] = {
                'status': 'failed',
                'progress': 0,
                'message': f'转换失败: {result}',
                'end_time': time.time()
            }
    except Exception as e:
        # 更新任务状态为失败
        conversion_tasks[task_id] = {
            'status': 'failed',
            'progress': 0,
            'message': f'转换过程中发生错误: {str(e)}',
            'end_time': time.time()
        }
    finally:
        # 清理临时Excel文件
        if os.path.exists(excel_path):
            os.remove(excel_path)

# 从数据库读取数据的函数
def read_from_db():
    with db_lock:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式，提高并发性能
        conn.execute("PRAGMA journal_mode=WAL;")
        query = "SELECT * FROM '人员、资质证书台账'"
        df = pd.read_sql_query(query, conn)
        conn.close()
        # 处理缺失值
        df.fillna('', inplace=True)
        return df

# 清理过期任务
def cleanup_expired_tasks():
    """
    清理24小时前的过期转换任务和筛选结果
    """
    current_time = time.time()
    expired_time = current_time - 24 * 3600
    
    # 清理转换任务
    expired_conversion_ids = []
    for task_id, task in conversion_tasks.items():
        if 'end_time' in task and task['end_time'] < expired_time:
            expired_conversion_ids.append(task_id)
    
    for task_id in expired_conversion_ids:
        conversion_tasks.pop(task_id, {})
    
    # 清理筛选结果（保留最新的100个结果）
    if len(filtered_results) > 100:
        # 获取结果ID列表
        result_ids = list(filtered_results.keys())
        # 保留最新的100个，删除旧的
        for result_id in result_ids[:-100]:
            filtered_results.pop(result_id, {})

# 登录页面
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        identity = request.form['identity'].strip()
        password = request.form['password'].strip()
        remember = request.form.get('remember') == 'on'
        
        # 获取用户信息
        user = get_user_by_identity(identity)
        
        if not user:
            return render_template('login.html', error='账号或密码错误')
        
        # 检查账号是否被锁定
        if user['locked_until']:
            locked_until = datetime.strptime(user['locked_until'], '%Y-%m-%d %H:%M:%S')
            if datetime.now() < locked_until:
                return render_template('login.html', error=f'账号已锁定，请{int((locked_until - datetime.now()).total_seconds() / 60)}分钟后重试')
        
        # 验证密码
        if not verify_password(user['password'], password):
            # 增加登录失败次数
            new_attempts = user['login_attempts'] + 1
            locked_until = None
            
            # 如果连续失败5次，锁定15分钟
            if new_attempts >= 5:
                locked_until = datetime.now() + timedelta(minutes=15)
                update_login_attempts(user['id'], new_attempts, locked_until.strftime('%Y-%m-%d %H:%M:%S'))
                return render_template('login.html', error='账号已锁定，请15分钟后重试')
            
            update_login_attempts(user['id'], new_attempts)
            return render_template('login.html', error=f'账号或密码错误，还有{5 - new_attempts}次机会')
        
        # 登录成功，更新登录时间和重置失败次数
        update_last_login(user['id'])
        
        # 设置会话
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['user_type'] = user.get('user_type', 'user')
        session['department'] = user.get('department', '')
        
        # 根据用户类型决定跳转页面
        if user.get('user_type') == 'admin':
            # 管理员跳转到主页（上传证书和证书查找界面）
            redirect_url = url_for('index')
        else:
            # 普通用户跳转到多证书筛选界面
            redirect_url = url_for('certificate_filter')
        
        # 如果勾选记住我，设置cookie
        if remember:
            response = make_response(redirect(redirect_url))
            response.set_cookie('user_id', str(user['id']), max_age=7*24*60*60)  # 7天
            return response
        
        return redirect(redirect_url)
    
    return render_template('login.html')

# 注册页面
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        confirm_password = request.form['confirm_password'].strip()
        email = request.form['email'].strip()
        phone = request.form['phone'].strip()
        user_type = request.form['user_type'].strip()
        department = request.form['department'].strip()
        admin_password = request.form.get('admin_password', '').strip()
        
        # 验证管理部门
        if not department:
            return render_template('register.html', error='管理部门不能为空')
        
        # 验证密码一致性
        if password != confirm_password:
            return render_template('register.html', error='两次输入的密码不一致')
        
        # 验证用户名格式
        if not re.match(r'^[a-zA-Z0-9_]{6,20}$', username):
            return render_template('register.html', error='用户名格式不正确，支持字母/数字/下划线，长度6-20位')
        
        # 验证密码强度
        if not re.match(r'^(?=.*[a-zA-Z])(?=.*\d)[a-zA-Z\d]{8,20}$', password):
            return render_template('register.html', error='密码格式不正确，8-20位，含字母+数字')
        
        # 验证邮箱格式
        if email and not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
            return render_template('register.html', error='邮箱格式不正确')
        
        # 验证手机号格式
        if phone and not re.match(r'^\d{11}$', phone):
            return render_template('register.html', error='手机号格式不正确，需11位数字')
        
        # 管理员验证 - 用户名必须以PT开头
        if user_type == 'admin':
            if not username.startswith('PT'):
                return render_template('register.html', error='注册失败：管理员用户名必须以PT开头')
        
        try:
            conn = sqlite3.connect(DB_FILE)
            cursor = conn.cursor()
            
            # 检查用户名是否已存在
            cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
            if cursor.fetchone():
                return render_template('register.html', error='用户名已存在')
            
            # 检查邮箱是否已存在
            if email:
                cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
                if cursor.fetchone():
                    return render_template('register.html', error='邮箱已被注册')
            
            # 检查手机号是否已存在
            if phone:
                cursor.execute('SELECT id FROM users WHERE phone = ?', (phone,))
                if cursor.fetchone():
                    return render_template('register.html', error='手机号已被注册')
            
            # 插入新用户
            hashed_password = hash_password(password)
            cursor.execute('''
            INSERT INTO users (username, password, email, phone, user_type, department)
            VALUES (?, ?, ?, ?, ?, ?)
            ''', (username, hashed_password, email, phone, user_type, department))
            
            conn.commit()
            conn.close()
            
            return redirect(url_for('login'))
        
        except sqlite3.IntegrityError as e:
            conn.close()
            return render_template('register.html', error='注册失败，数据重复')
        
        except Exception as e:
            conn.close()
            return render_template('register.html', error=f'注册失败：{str(e)}')
    
    return render_template('register.html')

# 注销功能
@app.route('/logout')
def logout():
    # 清除会话
    session.pop('user_id', None)
    session.pop('username', None)
    
    # 清除cookie
    response = make_response(redirect(url_for('login')))
    response.delete_cookie('user_id')
    
    return response

# 主页，直接显示筛选选项
@app.route('/')
@login_required
def index():
    return render_template('index.html')

# 文件上传路由
@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    """
    处理文件上传请求
    """
    try:
        # 检查是否有文件被上传
        if 'file' not in request.files:
            return jsonify({
                'success': False,
                'error': '未选择文件'
            })
        
        file = request.files['file']
        
        # 检查文件名是否为空
        if file.filename == '':
            return jsonify({
                'success': False,
                'error': '未选择文件'
            })
        
        # 检查文件类型
        if not allowed_file(file.filename):
            return jsonify({
                'success': False,
                'error': '只允许上传Excel文件(.xlsx, .xls)'
            })
        
        # 检查文件大小
        file.seek(0, os.SEEK_END)
        file_size = file.tell()
        file.seek(0)
        
        if file_size > MAX_FILE_SIZE:
            return jsonify({
                'success': False,
                'error': f'文件大小超过限制(最大{MAX_FILE_SIZE//(1024*1024)}MB)'
            })
        
        # 生成唯一文件名，避免冲突
        unique_filename = str(uuid.uuid4()) + '_' + file.filename
        file_path = os.path.join(UPLOAD_FOLDER, unique_filename)
        
        # 保存文件到服务器
        file.save(file_path)
        
        # 生成任务ID
        task_id = str(uuid.uuid4())
        
        # 启动异步转换任务
        thread = threading.Thread(
            target=async_convert,
            args=(task_id, file_path, file.filename)
        )
        thread.daemon = True
        thread.start()
        
        # 返回任务ID，用于查询进度
        return jsonify({
            'success': True,
            'task_id': task_id,
            'message': '文件上传成功，开始转换'
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'上传失败: {str(e)}'
        })

# 任务状态查询路由
@app.route('/task_status/<task_id>', methods=['GET'])
@login_required
def task_status(task_id):
    """
    查询转换任务状态
    """
    if task_id not in conversion_tasks:
        return jsonify({
            'success': False,
            'error': '任务ID不存在'
        })
    
    task = conversion_tasks[task_id]
    return jsonify({
        'success': True,
        'task': task
    })


# 筛选页面，用于输入关键字和配置优先级
@app.route('/filter', methods=['GET', 'POST'])
@login_required
def filter_data():
    if request.method == 'POST':
        keyword = request.form['keyword'].strip()
        priority = request.form.getlist('priority')

        try:
            df = read_from_db()

            # 确保'证书名称'列存在
            if '证书名称' not in df.columns:
                return render_template('filter.html', error='数据库表格式不正确，缺少"证书名称"列')

            # 筛选包含关键字的行
            filtered_df = df[df['证书名称'].astype(str).str.contains(keyword, na=False)]

            # 确保'管理部门'列存在
            if '管理部门' not in df.columns:
                return render_template('filter.html', error='数据库表格式不正确，缺少"管理部门"列')

            # 根据优先级排序
            if priority:
                # 创建优先级映射
                priority_map = {p: i for i, p in enumerate(priority)}
                # 对于不在优先级列表中的项，给予一个较大的值
                filtered_df['_priority'] = filtered_df['管理部门'].map(priority_map).fillna(len(priority_map))
                filtered_df = filtered_df.sort_values(by='_priority').drop('_priority', axis=1)

            # 生成唯一ID
            result_id = str(uuid.uuid4())
            # 存储筛选结果到服务器端
            filtered_results[result_id] = filtered_df.to_dict('records')
            # 只在会话中保存ID
            session['result_id'] = result_id
            return render_template('result.html', filtered_df=filtered_df)
        except Exception as e:
            return render_template('filter.html', error=f'处理数据时出错: {str(e)}')
    return render_template('filter.html')


# 显示详细信息页面
@app.route('/detail')
@login_required
def detail():
    name = request.args.get('name')
    if not name:
        return redirect(url_for('index'))

    try:
        df = read_from_db()
        # 查找姓名匹配的行
        filtered_rows = df[df['所属人员.姓名'] == name]
        if filtered_rows.empty:
            return redirect(url_for('filter_data'))

        # 获取人员基本信息（使用第一行）
        basic_info = filtered_rows.iloc[0].to_dict()
        # 提取所有证书信息
        certificates = []
        for _, row in filtered_rows.iterrows():
            cert_info = {
                'certificate_id': row['序号'],
                'certificate_name': row['证书名称'],
                'major': row['专业'],
                'issue_date': row['获取日期'],
                'expiry_date': row['到期日期'],
                'issuing_authority': row['发证机构'],
                'status': row['证书状态']
            }
            certificates.append(cert_info)

        return render_template('detail.html', basic_info=basic_info, certificates=certificates)
    except Exception as e:
        return render_template('index.html', error=f'读取数据时出错: {str(e)}')


# 多证书筛选页面
@app.route('/certificate_filter', methods=['GET', 'POST'])
@login_required
def certificate_filter():
    if request.method == 'POST':
        certificate_keywords = request.form['certificate_keywords'].strip()
        professional_keywords = request.form.get('professional_keywords', '').strip()
        priority = request.form.getlist('priority')

        try:
            df = read_from_db()
            df.fillna('', inplace=True)

            # 确保必要列存在
            if '证书名称' not in df.columns or '所属人员.姓名' not in df.columns:
                return render_template('certificate_filter.html', error='数据库表格式不正确，缺少必要的列')

            # 解析证书关键词，支持多种分隔符：,、，、;、；
            import re
            cert_keywords = [kw.strip() for kw in re.split(r'[,，;；、 ]', certificate_keywords) if kw.strip()]
            if not cert_keywords:
                return render_template('certificate_filter.html', error='请输入至少一个证书关键词')
            
            # 解析专业关键词，支持多种分隔符：,、，、;、；
            prof_keywords = [kw.strip() for kw in re.split(r'[,，;；、 ]', professional_keywords) if kw.strip()]

            # 检查是否需要部分匹配
            partial_match = request.form.get('partial_match') == 'true'
            # 获取部分匹配关键词数量（默认1）
            partial_match_count = int(request.form.get('partial_match_count', 1))
            
            # 预处理：为每个人员聚合证书和专业信息
            # 一次性分组，避免重复过滤
            person_groups = df.groupby('所属人员.姓名')
            person_cert_prof_dict = {}
            person_representative_rows = {}
            person_unique_certs = {}
            
            # 预处理阶段：O(N) where N is the total number of rows
            for name, group in person_groups:
                # 创建证书-专业映射，保存每个证书对应的专业
                cert_prof_map = {}
                for _, row in group.iterrows():
                    cert_name = row['证书名称']
                    prof = row['专业'] if '专业' in row else ''
                    if cert_name not in cert_prof_map:
                        cert_prof_map[cert_name] = set()
                    cert_prof_map[cert_name].add(prof)
                
                person_cert_prof_dict[name] = cert_prof_map
                
                # 保存唯一证书列表，保留原始顺序
                unique_certs = []
                seen = set()
                for cert in group['证书名称']:
                    if cert not in seen:
                        seen.add(cert)
                        unique_certs.append(cert)
                person_unique_certs[name] = unique_certs
                
                # 保存代表行，避免重复查找
                person_representative_rows[name] = group.iloc[0].to_dict()
            
            # 计算每个人员满足的关键词数量
            person_match_count = {}
            for name, cert_prof_map in person_cert_prof_dict.items():
                matched_cert_keywords = set()
                
                for cert, profs in cert_prof_map.items():
                    # 检查证书名称是否匹配任何证书关键词
                    cert_matched = any(kw in cert for kw in cert_keywords)
                    
                    if cert_matched:
                        # 如果有专业关键词，检查是否匹配
                        if prof_keywords:
                            # 检查该证书的专业是否匹配任何专业关键词
                            prof_matched = any(prof and kw in prof for kw in prof_keywords for prof in profs)
                            if prof_matched:
                                # 添加所有匹配的证书关键词
                                matched_cert_keywords.update(kw for kw in cert_keywords if kw in cert)
                        else:
                            # 没有专业关键词，直接添加所有匹配的证书关键词
                            matched_cert_keywords.update(kw for kw in cert_keywords if kw in cert)
                
                count = len(matched_cert_keywords)
                
                if (partial_match and count >= partial_match_count) or \
                   (not partial_match and count == len(cert_keywords)):
                    person_match_count[name] = count
            
            # 创建结果DataFrame - O(P) where P is the number of matched persons
            result_data = []
            for name, match_count in person_match_count.items():
                # 直接使用预处理好的数据
                representative_row = person_representative_rows[name].copy()
                # 使用预存的唯一证书列表，保留原始顺序
                cert_names = '、'.join(person_unique_certs[name])
                representative_row['证书名称'] = cert_names
                representative_row['match_count'] = match_count  # 添加满足数量
                result_data.append(representative_row)

            filtered_df = pd.DataFrame(result_data)
            
            # 排序：先按满足数量降序，再按管理部门
            filtered_df = filtered_df.sort_values(by=['match_count', '管理部门'], ascending=[False, True])
            
            # 根据优先级排序（如果有优先级设置）
            if priority and '管理部门' in filtered_df.columns:
                priority_map = {p: i for i, p in enumerate(priority)}
                filtered_df['_priority'] = filtered_df['管理部门'].map(priority_map).fillna(len(priority_map))
                filtered_df = filtered_df.sort_values(by=['match_count', '_priority'], ascending=[False, True]).drop('_priority', axis=1)

            # 生成唯一ID
            result_id = str(uuid.uuid4())
            # 存储筛选结果到服务器端
            filtered_results[result_id] = filtered_df.to_dict('records')
            # 只在会话中保存ID
            session['result_id'] = result_id
            return render_template('result.html', filtered_df=filtered_df, certificate_names=certificate_keywords, is_certificate_filter=True, partial_match=str(partial_match).lower(), partial_match_count=str(partial_match_count))
        except Exception as e:
            return render_template('certificate_filter.html', error=f'处理数据时出错: {str(e)}')
    return render_template('certificate_filter.html')


# 获取所有用户信息
@app.route('/get_all_users')
@login_required
def get_all_users():
    """
    获取所有用户信息（仅管理员可访问）
    """
    if session.get('user_type') != 'admin':
        return jsonify({
            'success': False,
            'error': '无权限访问该功能'
        })
    
    try:
        with db_lock:
            conn = sqlite3.connect(DB_FILE)
            conn.execute("PRAGMA journal_mode=WAL;")
            cursor = conn.cursor()
            cursor.execute('SELECT username, user_type, department FROM users ORDER BY username')
            users = cursor.fetchall()
            conn.close()
        
        user_list = [{
            'username': user[0],
            'user_type': user[1],
            'department': user[2]
        } for user in users]
        
        return jsonify({
            'success': True,
            'users': user_list
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        })

# 获取查询统计数据
@app.route('/get_stats')
@login_required
def get_stats():
    """
    获取按管理部门维度统计的用户使用频次数据
    """
    # 只有管理员可以访问
    if session.get('user_type') != 'admin':
        return jsonify({
            'success': False,
            'error': '无权限访问该功能'
        })
    
    try:
        conn = sqlite3.connect(DB_FILE)
        # 启用WAL模式
        conn.execute("PRAGMA journal_mode=WAL;")
        cursor = conn.cursor()
        
        # 查询按管理部门统计的用户数量
        cursor.execute('''
        SELECT department, COUNT(*) as count 
        FROM users 
        GROUP BY department 
        ORDER BY count DESC
        ''')
        
        stats = []
        for row in cursor.fetchall():
            stats.append({
                'department': row[0],
                'count': row[1]
            })
        
        conn.close()
        
        return jsonify({
            'success': True,
            'stats': stats
        })
    
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        })

# 密码管理页面
@app.route('/password_management', methods=['GET', 'POST'])
@login_required
def password_management():
    """
    密码管理页面，支持管理员修改自身密码和其他用户密码
    """
    # 只有管理员可以访问
    if session.get('user_type') != 'admin':
        return redirect(url_for('index'))
    
    # 获取所有用户信息
    try:
        with db_lock:
            conn = sqlite3.connect(DB_FILE)
            conn.execute("PRAGMA journal_mode=WAL;")
            cursor = conn.cursor()
            cursor.execute('SELECT username, user_type, department FROM users ORDER BY username')
            users = cursor.fetchall()
            conn.close()
        
        user_list = [{
            'username': user[0],
            'user_type': user[1],
            'department': user[2]
        } for user in users]
    except Exception as e:
        return render_template('password_management.html', error=f'获取用户列表失败: {str(e)}')
    
    if request.method == 'POST':
        action = request.form.get('action')
        
        # 修改自身密码
        if action == 'change_own':
            current_password = request.form.get('current_password')
            new_password = request.form.get('new_password')
            confirm_new_password = request.form.get('confirm_new_password')
            
            # 验证密码一致性
            if new_password != confirm_new_password:
                return render_template('password_management.html', users=user_list, error='两次输入的密码不一致')
            
            # 验证密码强度
            if not re.match(r'^(?=.*[a-zA-Z])(?=.*\d)[a-zA-Z\d]{8,20}$', new_password):
                return render_template('password_management.html', users=user_list, error='密码格式不正确，8-20位，含字母+数字')
            
            # 获取当前用户信息
            user = get_user_by_identity(session['username'])
            if not user:
                return render_template('password_management.html', users=user_list, error='用户不存在')
            
            # 验证当前密码
            if not verify_password(user['password'], current_password):
                return render_template('password_management.html', users=user_list, error='当前密码错误')
            
            # 更新密码
            try:
                hashed_password = hash_password(new_password)
                with db_lock:
                    conn = sqlite3.connect(DB_FILE)
                    conn.execute("PRAGMA journal_mode=WAL;")
                    cursor = conn.cursor()
                    cursor.execute('''
                    UPDATE users SET password = ?, updated_at = CURRENT_TIMESTAMP 
                    WHERE username = ?
                    ''', (hashed_password, session['username']))
                    conn.commit()
                    conn.close()
                
                return render_template('password_management.html', users=user_list, success='密码修改成功')
            except Exception as e:
                return render_template('password_management.html', users=user_list, error=f'密码修改失败: {str(e)}')
        
        # 修改其他用户密码
        elif action == 'change_other':
            target_username = request.form.get('target_username')
            new_password = request.form.get('other_new_password')
            confirm_new_password = request.form.get('other_confirm_new_password')
            
            # 验证密码一致性
            if new_password != confirm_new_password:
                return render_template('password_management.html', users=user_list, error='两次输入的密码不一致')
            
            # 验证密码强度
            if not re.match(r'^(?=.*[a-zA-Z])(?=.*\d)[a-zA-Z\d]{8,20}$', new_password):
                return render_template('password_management.html', users=user_list, error='密码格式不正确，8-20位，含字母+数字')
            
            # 不能修改自己的密码
            if target_username == session['username']:
                return render_template('password_management.html', users=user_list, error='不能修改自己的密码，请使用修改自身密码选项')
            
            # 验证目标用户存在
            target_user = get_user_by_identity(target_username)
            if not target_user:
                return render_template('password_management.html', users=user_list, error='目标用户不存在')
            
            # 更新密码
            try:
                hashed_password = hash_password(new_password)
                with db_lock:
                    conn = sqlite3.connect(DB_FILE)
                    conn.execute("PRAGMA journal_mode=WAL;")
                    cursor = conn.cursor()
                    cursor.execute('''
                    UPDATE users SET password = ?, updated_at = CURRENT_TIMESTAMP 
                    WHERE username = ?
                    ''', (hashed_password, target_username))
                    conn.commit()
                    conn.close()
                
                return render_template('password_management.html', users=user_list, success=f'用户 {target_username} 的密码修改成功')
            except Exception as e:
                return render_template('password_management.html', users=user_list, error=f'密码修改失败: {str(e)}')
        
    return render_template('password_management.html', users=user_list)

# 下载筛选结果
@app.route('/download')
@login_required
def download():
    try:
        # 从会话中获取结果ID
        if 'result_id' not in session or not session['result_id']:
            return render_template('index.html', error='没有可下载的筛选结果，请先进行筛选')
        
        result_id = session['result_id']
        
        # 从服务器端获取筛选结果
        if result_id not in filtered_results or not filtered_results[result_id]:
            return render_template('index.html', error='筛选结果已过期，请重新进行筛选')
        
        # 将服务器端数据转换为DataFrame
        filtered_df = pd.DataFrame(filtered_results[result_id])
        
        # 准备导出的列名和顺序
        required_columns = [
            '所属人员.姓名',
            '证书名称',
            '证书等级',
            '专业',
            '发证机构',
            '管理部门',
            '到期日期'
        ]
        
        # 确保所有必需列存在
        for col in required_columns:
            if col not in filtered_df.columns:
                filtered_df[col] = ''
        
        # 选择需要的列
        export_df = filtered_df[required_columns].copy()
        
        # 按所属人员.姓名分组，合并同一人员的证书信息
        def combine_cert_info(x):
            result = {
                '所属人员.姓名': x['所属人员.姓名'].iloc[0],
                '证书名称': '、'.join(sorted(set(x['证书名称']))),
                '证书等级': '、'.join(sorted(set(x['证书等级']))),
                '专业': '、'.join(sorted(set(x['专业']))),
                '发证机构': '、'.join(sorted(set(x['发证机构']))),
                '管理部门': x['管理部门'].iloc[0],
                '到期日期': '、'.join(sorted(set(x['到期日期'])))
            }
            return pd.Series(result)
        
        # 获取原始顺序的唯一姓名列表
        original_order = export_df['所属人员.姓名'].unique().tolist()
        
        # 按人员分组，合并证书信息
        grouped_df = export_df.groupby('所属人员.姓名').apply(combine_cert_info).reset_index(drop=True)
        
        # 保持与原始筛选结果相同的顺序
        grouped_df['_original_order'] = grouped_df['所属人员.姓名'].map(lambda x: original_order.index(x))
        grouped_df = grouped_df.sort_values('_original_order').drop('_original_order', axis=1)
        
        # 生成Excel文件
        buffer = BytesIO()
        with pd.ExcelWriter(buffer, engine='xlsxwriter') as writer:
            grouped_df.to_excel(writer, index=False, sheet_name='筛选结果')
            
            # 设置列宽
            workbook = writer.book
            worksheet = writer.sheets['筛选结果']
            
            # 设置列宽，根据内容调整
            column_widths = {
                '所属人员.姓名': 15,
                '证书名称': 30,
                '证书等级': 15,
                '专业': 20,
                '发证机构': 25,
                '管理部门': 15,
                '到期日期': 15
            }
            
            for i, col in enumerate(required_columns):
                worksheet.set_column(i, i, column_widths.get(col, 15))

        buffer.seek(0)
        
        # 生成文件名
        filename = "筛选结果.xlsx"
        
        return send_file(
            buffer,
            as_attachment=True,
            download_name=filename,
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        )
    except Exception as e:
        return render_template('index.html', error=f'下载文件时出错: {str(e)}')


from waitress import serve

if __name__ == '__main__':
    # 使用Waitress服务器替换Flask开发服务器
    # 配置支持60+并发连接，调整threads参数以提高并发性能
    serve(app, host='0.0.0.0', port=8000, threads=64, connection_limit=100)