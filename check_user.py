import sqlite3
import bcrypt
from datetime import datetime

# 数据库文件路径
DB_FILE = '人员资质证书.db'

# 检查用户账号
username = 'PT123123123'

# 连接数据库
conn = sqlite3.connect(DB_FILE)
cursor = conn.cursor()

print(f"检查用户账号: {username}")
print("=" * 50)

# 查询用户信息
cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
user = cursor.fetchone()

if user:
    print(f"用户ID: {user[0]}")
    print(f"用户名: {user[1]}")
    print(f"密码哈希: {user[2]}")
    print(f"邮箱: {user[3]}")
    print(f"手机号: {user[4]}")
    print(f"创建时间: {user[5]}")
    print(f"更新时间: {user[6]}")
    print(f"最后登录: {user[7]}")
    print(f"登录失败次数: {user[8]}")
    print(f"锁定时间: {user[9]}")
    print(f"用户类型: {user[10]}")
    print(f"部门: {user[11]}")
    
    # 检查账号是否被锁定
    if user[9]:
        locked_until = datetime.strptime(user[9], '%Y-%m-%d %H:%M:%S')
        if datetime.now() < locked_until:
            print(f"\n⚠️  账号已锁定，锁定时间至: {locked_until}")
        else:
            print(f"\n✅  锁定时间已过期，账号可正常使用")
    else:
        print(f"\n✅  账号未被锁定")
    
    # 验证密码
    test_password = 'PT123123123a'
    hashed_password = user[2]
    is_password_correct = bcrypt.checkpw(test_password.encode('utf-8'), hashed_password.encode('utf-8'))
    print(f"\n密码验证结果: {'✅  密码正确' if is_password_correct else '❌  密码错误'}")
    
else:
    print(f"❌  未找到用户: {username}")
    
    # 查询所有用户，看看是否有其他用户
    cursor.execute('SELECT username, user_type, department FROM users')
    users = cursor.fetchall()
    print(f"\n数据库中存在的用户:")
    for u in users:
        print(f"- {u[0]} ({u[1]} - {u[2]})")

# 关闭数据库连接
conn.close()