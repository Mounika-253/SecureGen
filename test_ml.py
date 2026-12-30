from ml_analyzer import analyze_ml

code = """
query = "SELECT * FROM users WHERE id=" + user_input
"""

print(analyze_ml(code))