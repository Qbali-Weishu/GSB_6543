#!/usr/bin/env python3
"""
故意写得有漏洞的演示Web应用
用于测试漏洞扫描器
"""

import sqlite3
import subprocess
import time
from flask import Flask, request, render_template_string, make_response

app = Flask(__name__)
DATABASE = 'test.db'


def get_db_connection():
    """获取数据库连接"""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


@app.route('/')
def index():
    """首页"""
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>有漏洞的演示应用</title>
        <style>
            body { font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; }
            h1 { color: #333; }
            .endpoint { margin: 20px 0; padding: 15px; background: #f5f5f5; border-radius: 5px; }
            .endpoint h3 { margin-top: 0; color: #0066cc; }
            .vuln-type { color: #cc0000; font-weight: bold; }
            .code { background: #fff; padding: 10px; border-radius: 3px; font-family: monospace; margin: 10px 0; }
        </style>
    </head>
    <body>
        <h1>有漏洞的演示应用</h1>
        <p>此应用包含以下故意设计的漏洞，用于测试漏洞扫描器：</p>
        
        <div class="endpoint">
            <h3>1. SQL注入 - /user</h3>
            <p><span class="vuln-type">漏洞类型: SQL注入 (时间盲注 + 错误注入)</span></p>
            <p>URL参数: id</p>
            <div class="code">
                GET /user?id=1<br>
                GET /user?id=1' AND SLEEP(5)-- <br>
                GET /user?id=1' OR '1'='1
            </div>
        </div>
        
        <div class="endpoint">
            <h3>2. 反射型XSS - /search</h3>
            <p><span class="vuln-type">漏洞类型: 反射型XSS</span></p>
            <p>URL参数: q</p>
            <div class="code">
                GET /search?q=test<br>
                GET /search?q=&lt;script&gt;alert(1)&lt;/script&gt;
            </div>
        </div>
        
        <div class="endpoint">
            <h3>3. 命令注入 - /ping</h3>
            <p><span class="vuln-type">漏洞类型: 命令注入</span></p>
            <p>URL参数: host</p>
            <div class="code">
                GET /ping?host=127.0.0.1<br>
                GET /ping?host=127.0.0.1; sleep 5 #
            </div>
        </div>
        
        <div class="endpoint">
            <h3>4. POST SQL注入 - /login</h3>
            <p><span class="vuln-type">漏洞类型: SQL注入 (POST参数)</span></p>
            <p>POST参数: username, password</p>
            <div class="code">
                POST /login<br>
                Content-Type: application/x-www-form-urlencoded<br><br>
                username=admin'-- &password=anything
            </div>
        </div>
        
        <div class="endpoint">
            <h3>5. POST命令注入 - /execute</h3>
            <p><span class="vuln-type">漏洞类型: 命令注入 (POST参数)</span></p>
            <p>POST参数: cmd</p>
            <div class="code">
                POST /execute<br>
                Content-Type: application/x-www-form-urlencoded<br><br>
                cmd=ls; sleep 5 #
            </div>
        </div>
    </body>
    </html>
    '''
    return html


@app.route('/user')
def user_profile():
    """
    SQL注入漏洞点
    直接使用字符串拼接构建SQL查询
    """
    user_id = request.args.get('id', '1')
    
    # 模拟SLEEP()函数的效果（SQLite不支持原生SLEEP）
    if 'SLEEP(' in user_id.upper() or 'sleep(' in user_id:
        # 提取睡眠时间
        import re
        match = re.search(r'SLEEP\((\d+)\)', user_id, re.IGNORECASE)
        if match:
            sleep_time = int(match.group(1))
            time.sleep(sleep_time)
    
    # 危险：直接拼接用户输入到SQL查询中
    query = f"SELECT * FROM users WHERE id = {user_id}"
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        conn.close()
        
        if user:
            html = f'''
            <!DOCTYPE html>
            <html>
            <head><title>用户信息</title></head>
            <body>
                <h1>用户信息</h1>
                <p>ID: {user[0]}</p>
                <p>用户名: {user[1]}</p>
                <p>邮箱: {user[3]}</p>
                <p>角色: {user[4]}</p>
            </body>
            </html>
            '''
            return html
        else:
            return "<h1>用户不存在</h1>", 404
    except sqlite3.Error as e:
        # 危险：返回详细的SQL错误信息
        return f"<h1>数据库错误</h1><p>{str(e)}</p>", 500


@app.route('/search')
def search():
    """
    反射型XSS漏洞点
    直接将用户输入回显到HTML页面，没有进行任何过滤
    """
    query = request.args.get('q', '')
    
    # 危险：直接将用户输入渲染到HTML中
    html = f'''
    <!DOCTYPE html>
    <html>
    <head><title>搜索结果</title></head>
    <body>
        <h1>搜索结果</h1>
        <p>您搜索的关键词是: {query}</p>
        <form method="GET" action="/search">
            <input type="text" name="q" placeholder="输入搜索关键词">
            <button type="submit">搜索</button>
        </form>
    </body>
    </html>
    '''
    return html


@app.route('/ping')
def ping():
    """
    命令注入漏洞点
    直接将用户输入传递给系统命令
    """
    host = request.args.get('host', '127.0.0.1')
    
    # 危险：直接使用用户输入构建系统命令
    cmd = f"ping -c 1 {host}"
    
    try:
        result = subprocess.check_output(
            cmd, 
            shell=True, 
            stderr=subprocess.STDOUT,
            timeout=15
        )
        output = result.decode('utf-8')
    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8')
    except subprocess.TimeoutExpired:
        output = "命令执行超时"
    except Exception as e:
        output = f"错误: {str(e)}"
    
    html = f'''
    <!DOCTYPE html>
    <html>
    <head><title>Ping 工具</title></head>
    <body>
        <h1>Ping 工具</h1>
        <form method="GET" action="/ping">
            <input type="text" name="host" placeholder="输入主机地址" value="{host}">
            <button type="submit">Ping</button>
        </form>
        <h2>执行结果:</h2>
        <pre>{output}</pre>
    </body>
    </html>
    '''
    return html


@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    POST参数的SQL注入漏洞点
    同时支持表单和JSON格式的POST请求
    """
    if request.method == 'GET':
        html = '''
        <!DOCTYPE html>
        <html>
        <head><title>登录</title></head>
        <body>
            <h1>用户登录</h1>
            <form method="POST" action="/login">
                <div>
                    <label>用户名:</label>
                    <input type="text" name="username">
                </div>
                <div>
                    <label>密码:</label>
                    <input type="password" name="password">
                </div>
                <button type="submit">登录</button>
            </form>
        </body>
        </html>
        '''
        return html
    
    # 同时支持表单和JSON格式的POST请求
    if request.is_json:
        data = request.get_json()
        username = data.get('username', '')
        password = data.get('password', '')
    else:
        username = request.form.get('username', '')
        password = request.form.get('password', '')
    
    # 模拟SLEEP()函数的效果（SQLite不支持原生SLEEP）
    combined_input = username + ' ' + password
    if 'SLEEP(' in combined_input.upper():
        import re
        match = re.search(r'SLEEP\((\d+)\)', combined_input, re.IGNORECASE)
        if match:
            sleep_time = int(match.group(1))
            time.sleep(sleep_time)
    
    # 危险：直接拼接用户输入到SQL查询中
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        conn.close()
        
        if user:
            return f"<h1>登录成功</h1><p>欢迎, {user[1]}!</p><p>角色: {user[4]}</p>"
        else:
            return "<h1>登录失败</h1><p>用户名或密码错误</p>"
    except sqlite3.Error as e:
        # 危险：返回详细的SQL错误信息
        return f"<h1>数据库错误</h1><p>{str(e)}</p>", 500


@app.route('/execute', methods=['GET', 'POST'])
def execute():
    """
    POST参数的命令注入漏洞点
    同时支持表单和JSON格式的POST请求
    """
    if request.method == 'GET':
        html = '''
        <!DOCTYPE html>
        <html>
        <head><title>命令执行</title></head>
        <body>
            <h1>命令执行工具</h1>
            <form method="POST" action="/execute">
                <div>
                    <label>输入命令:</label>
                    <input type="text" name="cmd" placeholder="例如: ls -la">
                </div>
                <button type="submit">执行</button>
            </form>
        </body>
        </html>
        '''
        return html
    
    # 同时支持表单和JSON格式的POST请求
    if request.is_json:
        data = request.get_json()
        cmd = data.get('cmd', '')
    else:
        cmd = request.form.get('cmd', '')
    
    if not cmd:
        return "<h1>错误</h1><p>请输入命令</p>"
    
    # 危险：直接执行用户输入的命令
    try:
        result = subprocess.check_output(
            cmd, 
            shell=True, 
            stderr=subprocess.STDOUT,
            timeout=15
        )
        output = result.decode('utf-8')
    except subprocess.CalledProcessError as e:
        output = e.output.decode('utf-8')
    except subprocess.TimeoutExpired:
        output = "命令执行超时"
    except Exception as e:
        output = f"错误: {str(e)}"
    
    html = f'''
    <!DOCTYPE html>
    <html>
    <head><title>命令执行结果</title></head>
    <body>
        <h1>命令执行结果</h1>
        <form method="POST" action="/execute">
            <div>
                <label>输入命令:</label>
                <input type="text" name="cmd" placeholder="例如: ls -la" value="{cmd}">
            </div>
            <button type="submit">执行</button>
        </form>
        <h2>执行结果:</h2>
        <pre>{output}</pre>
    </body>
    </html>
    '''
    return html


if __name__ == '__main__':
    print("=" * 60)
    print("有漏洞的演示Web应用")
    print("=" * 60)
    print("警告：此应用包含故意设计的安全漏洞！")
    print("仅用于漏洞扫描器测试目的！")
    print("=" * 60)
    print("可用的注入点：")
    print("  1. /user?id=1        - SQL注入 (时间盲注 + 错误注入)")
    print("  2. /search?q=test    - 反射型XSS")
    print("  3. /ping?host=127.0.0.1 - 命令注入")
    print("  4. /login            - POST SQL注入")
    print("  5. /execute          - POST命令注入")
    print("=" * 60)
    
    app.run(host='0.0.0.0', port=5001, debug=True)
