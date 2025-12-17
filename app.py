from flask import Flask, request, jsonify, render_template_string
import time
from collections import defaultdict
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

# ========= CONFIG =========
MAX_ATTEMPTS = 5
IP_LOCK_TIME = 10 * 60
GLOBAL_WINDOW = 20 * 60
GLOBAL_IP_LIMIT = 5
GLOBAL_LOCK_TIME = 10 * 60

CORRECT_USER = "admin"
CORRECT_PASS = "12345"

# ========= STATE =========
ip_attempts = defaultdict(int)
ip_lock_until = {}
ip_first_seen = {}
global_lock_until = 0

# ========= HTML =========
HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Secure Login</title>
<style>
body {
    margin:0;
    height:100vh;
    display:flex;
    justify-content:center;
    align-items:center;
    background:#020617;
    font-family: Arial;
}
.login-box {
    width:360px;
    padding:35px;
    background:#020617;
    border-radius:16px;
    box-shadow:0 0 30px rgba(0,255,255,0.35);
    text-align:center;
}
h2 { color:#22d3ee; }
input {
    width:100%;
    padding:12px;
    margin:10px 0;
    border-radius:10px;
    border:1px solid #22d3ee;
    background:#020617;
    color:white;
}
button {
    width:100%;
    padding:12px;
    border-radius:10px;
    border:1px solid #22d3ee;
    background:transparent;
    color:#22d3ee;
    cursor:pointer;
}
button:hover {
    background:#22d3ee;
    color:black;
}
.message {
    margin-top:15px;
    color:#e5e7eb;
}
</style>
</head>
<body>
<div class="login-box">
<h2>SECURE LOGIN</h2>
<form method="post">
<input name="username" placeholder="Username" required>
<input type="password" name="password" placeholder="Password" required>
<button type="submit">LOGIN</button>
</form>
<div class="message">{{ msg }}</div>
</div>
</body>
</html>
"""

# ========= AUTH FUNCTION =========
def authenticate(ip, ua, username, password):
    global global_lock_until
    now = time.time()

    # Global lock
    if global_lock_until > now:
        return f"🚫 Global Lock ({int(global_lock_until - now)}s)"

    # Cleanup
    for old_ip, t in list(ip_first_seen.items()):
        if now - t > GLOBAL_WINDOW:
            ip_first_seen.pop(old_ip, None)
            ip_attempts.pop(old_ip, None)
            ip_lock_until.pop(old_ip, None)

    ip_first_seen.setdefault(ip, now)

    if len(ip_first_seen) > GLOBAL_IP_LIMIT:
        global_lock_until = now + GLOBAL_LOCK_TIME
        return "🚫 Global Lock Activated"

    if ip_lock_until.get(ip, 0) > now:
        return f"🔒 IP Locked ({int(ip_lock_until[ip] - now)}s)"

    if username == CORRECT_USER and password == CORRECT_PASS:
        ip_attempts[ip] = 0
        return f"✅ Authorized ({ua})"

    ip_attempts[ip] += 1
    if ip_attempts[ip] >= MAX_ATTEMPTS:
        ip_lock_until[ip] = now + IP_LOCK_TIME
        return "🔒 IP Locked (Too many attempts)"

    return f"❌ Invalid | Attempts left: {MAX_ATTEMPTS - ip_attempts[ip]}"

# ========= ROUTES =========
@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
        ua = request.headers.get("User-Agent", "Unknown")
        msg = authenticate(
            client_ip,
            ua,
            request.form["username"],
            request.form["password"]
        )
    return render_template_string(HTML, msg=msg)

@app.route("/auth", methods=["POST"])
def api_auth():
    data = request.json
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    ua = request.headers.get("User-Agent", "Unknown")
    result = authenticate(client_ip, ua, data["username"], data["password"])
    return jsonify({"result": result})

if __name__ == "__main__":
    app.run()
