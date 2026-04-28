import sqlite3

# 连接数据库
conn = sqlite3.connect('人员资质证书.db')
cursor = conn.cursor()

# 查询所有用户信息（不包含密码）
cursor.execute('SELECT username, user_type, department FROM users')
users = cursor.fetchall()

print('注册用户信息：')
print('-' * 50)
for user in users:
    print(f'用户名：{user[0]}')
    print(f'用户类型：{user[1]}')
    print(f'部门：{user[2]}')
    print('-' * 50)

# 关闭数据库连接
conn.close()

print('\n注意：密码是通过bcrypt加密存储的，无法直接查看明文密码。')
print('如果您忘记了密码，建议您重新注册一个新账号。')