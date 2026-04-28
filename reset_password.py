import sqlite3
import bcrypt

# 数据库文件路径
DB_FILE = '人员资质证书.db'

# 要重置密码的用户
username = 'PT123123'
new_password = 'PT123123a'  # 用户提供的密码

# 连接数据库
conn = sqlite3.connect(DB_FILE)
cursor = conn.cursor()

print(f"重置用户 {username} 的密码为: {new_password}")
print("=" * 50)

# 生成密码哈希
hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

# 更新密码和登录尝试次数
cursor.execute('''
UPDATE users SET password = ?, login_attempts = 0, locked_until = NULL, updated_at = CURRENT_TIMESTAMP 
WHERE username = ?
''', (hashed_password, username))

# 检查更新结果
if cursor.rowcount > 0:
    print(f"✅  成功重置用户 {username} 的密码")
    print(f"密码哈希: {hashed_password}")
    
    # 验证重置后的密码
    cursor.execute('SELECT password FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    if user:
        is_correct = bcrypt.checkpw(new_password.encode('utf-8'), user[0].encode('utf-8'))
        print(f"重置后密码验证: {'✅  密码正确' if is_correct else '❌  密码错误'}")
else:
    print(f"❌  未找到用户 {username}，密码重置失败")

# 提交更改并关闭连接
conn.commit()
conn.close()

print("\n操作完成!")