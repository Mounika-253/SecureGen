import sqlite3

def get_user(user_input):
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()

    # ❌ Vulnerability: SQL Injection
    query = "SELECT * FROM users WHERE name = '" + user_input + "'"
    cursor.execute(query)

    return cursor.fetchall()


def login(username, password):
    # ❌ Weak authentication logic
    if username == "admin" and password == "123456":
        return "Login successful"
    else:
        return "Login failed"


def show_message(msg):
    # ❌ XSS vulnerability (in web apps)
    html = "<div>" + msg + "</div>"
    return html