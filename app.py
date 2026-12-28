
import os

from flask import (
    Flask,
    render_template_string,
    redirect,
    url_for,
    session,
    request,
    flash
)

from database import (
    init_db,
    get_dashboard_summary,
    get_computers,
    get_recent_events,
    get_incidents
)

from security_auth import (
    setup_security,
    login_required,
    csrf_token,
    verify_login,
    logout_user,
    check_csrf
)


# =========================================================
# SENTINELAI - GROUP 1
# PYTHON + FLASK MAIN WEBSITE
# =========================================================


# 1. CREATE FLASK APPLICATION

app = Flask(__name__)


# =========================================================
# 2. APPLICATION CONFIGURATION
# =========================================================

setup_security(app)


# =========================================================
# 3. INITIALIZE DATABASE
# =========================================================

init_db()


# =========================================================
# 4. DASHBOARD HTML
# =========================================================

DASHBOARD_HTML = """

<!DOCTYPE html>

<html>

<head>

<title>SentinelAI Security Dashboard</title>

<meta name="viewport" content="width=device-width, initial-scale=1">

<style>

body {
    margin: 0;
    font-family: Arial, sans-serif;
    background: #0f172a;
    color: white;
}

.sidebar {
    width: 230px;
    height: 100vh;
    background: #020617;
    position: fixed;
    padding: 20px;
    box-sizing: border-box;
}

.sidebar h2 {
    color: #38bdf8;
}

.sidebar a {
    display: block;
    padding: 12px;
    margin-top: 10px;
    color: white;
    text-decoration: none;
    border-radius: 5px;
}

.sidebar a:hover {
    background: #1e293b;
}

.main {
    margin-left: 250px;
    padding: 25px;
}

.header {
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 20px;
    margin-top: 25px;
}

.card {
    background: #1e293b;
    padding: 20px;
    border-radius: 10px;
}

.card h3 {
    color: #94a3b8;
}

.card p {
    font-size: 28px;
    font-weight: bold;
}

.panel {
    background: #1e293b;
    padding: 20px;
    margin-top: 25px;
    border-radius: 10px;
}

table {
    width: 100%;
    border-collapse: collapse;
}

th, td {
    padding: 12px;
    text-align: left;
    border-bottom: 1px solid #334155;
}

th {
    color: #38bdf8;
}

.status {
    color: #f87171;
}

button {
    background: #0284c7;
    color: white;
    border: none;
    padding: 10px 15px;
    border-radius: 5px;
    cursor: pointer;
}

button:hover {
    background: #0369a1;
}

@media screen and (max-width: 700px) {

    .sidebar {
        width: 100%;
        height: auto;
        position: relative;
    }

    .main {
        margin-left: 0;
    }

}

</style>

</head>

<body>

<div class="sidebar">

    <h2>SentinelAI</h2>

    <p>Security Operations Center</p>

    <a href="/">Dashboard</a>

    <a href="/computers">Endpoints</a>

    <a href="/events">Security Events</a>

    <a href="/incidents">Incidents</a>

    <a href="/report">Reports</a>

    <a href="/logout">Logout</a>

</div>


<div class="main">

    <div class="header">

        <div>

            <h1>Security Dashboard</h1>

            <p>Welcome, {{ username }}</p>

        </div>

        <div>

            <button onclick="location.reload()">
                Refresh Dashboard
            </button>

        </div>

    </div>


    <div class="cards">

        <div class="card">

            <h3>Connected Endpoints</h3>

            <p>{{ summary.computers }}</p>

        </div>


        <div class="card">

            <h3>Total Security Events</h3>

            <p>{{ summary.events }}</p>

        </div>


        <div class="card">

            <h3>Open Incidents</h3>

            <p>{{ summary.open_incidents }}</p>

        </div>


        <div class="card">

            <h3>Critical Alerts</h3>

            <p>{{ summary.critical }}</p>

        </div>

    </div>


    <div class="panel">

        <h2>Recent Security Events</h2>

        <table>

            <tr>

                <th>Computer</th>

                <th>Event</th>

                <th>Severity</th>

                <th>Time</th>

            </tr>

            {% for event in events %}

            <tr>

                <td>{{ event.computer_name }}</td>

                <td>{{ event.event_type }}</td>

                <td class="status">{{ event.severity }}</td>

                <td>{{ event.event_time }}</td>

            </tr>

            {% else %}

            <tr>

                <td colspan="4">
                    No security events received yet.
                </td>

            </tr>

            {% endfor %}

        </table>

    </div>


    <div class="panel">

        <h2>Recent Incidents</h2>

        <table>

            <tr>

                <th>Incident</th>

                <th>Severity</th>

                <th>Status</th>

                <th>Created</th>

            </tr>

            {% for incident in incidents %}

            <tr>

                <td>{{ incident.title }}</td>

                <td class="status">{{ incident.severity }}</td>

                <td>{{ incident.status }}</td>

                <td>{{ incident.created_at }}</td>

            </tr>

            {% else %}

            <tr>

                <td colspan="4">
                    No incidents detected yet.
                </td>

            </tr>

            {% endfor %}

        </table>

    </div>

</div>

</body>

</html>

"""


# =========================================================
# 5. LOGIN PAGE
# =========================================================

LOGIN_HTML = """

<!DOCTYPE html>

<html>

<head>

<title>SentinelAI Login</title>

<style>

body {
    background: #0f172a;
    color: white;
    font-family: Arial;
    display: flex;
    justify-content: center;
    align-items: center;
    height: 100vh;
}

.login-box {
    background: #1e293b;
    padding: 35px;
    width: 320px;
    border-radius: 10px;
}

input {
    width: 100%;
    padding: 12px;
    margin-top: 10px;
    margin-bottom: 15px;
    box-sizing: border-box;
}

button {
    width: 100%;
    padding: 12px;
    background: #0284c7;
    color: white;
    border: none;
    cursor: pointer;
}

h1 {
    color: #38bdf8;
}

</style>

</head>

<body>

<div class="login-box">

    <h1>SentinelAI</h1>

    <p>Security Operations Center Login</p>

    {% with messages = get_flashed_messages() %}

        {% for message in messages %}

            <p style="color:red;">{{ message }}</p>

        {% endfor %}

    {% endwith %}

    <form method="POST">

        <input type="hidden"
               name="csrf_token"
               value="{{ csrf_token() }}">

        <label>Username</label>

        <input type="text"
               name="username"
               required>

        <label>Password</label>

        <input type="password"
               name="password"
               required>

        <button type="submit">
            Login
        </button>

    </form>

</div>

</body>

</html>

"""


# =========================================================
# 6. LOGIN ROUTE
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        if not check_csrf(request.form.get("csrf_token")):

            flash("Invalid security token.")

            return redirect(url_for("login"))

        username = request.form.get("username")

        password = request.form.get("password")

        if verify_login(username, password):

            session["username"] = username

            return redirect(url_for("dashboard"))

        flash("Incorrect username or password.")

    return render_template_string(LOGIN_HTML)


# =========================================================
# 7. MAIN DASHBOARD
# =========================================================

@app.route("/")
@login_required
def dashboard():

    summary = get_dashboard_summary()

    computers = get_computers()

    events = get_recent_events()

    incidents = get_incidents()

    return render_template_string(
        DASHBOARD_HTML,
        username=session.get("username"),
        summary=summary,
        computers=computers,
        events=events,
        incidents=incidents
    )


# =========================================================
# 8. ENDPOINTS PAGE
# =========================================================

@app.route("/computers")
@login_required
def computers_page():

    computers = get_computers()

    return render_template_string("""

    <h1>SentinelAI Endpoints</h1>

    <table border="1" cellpadding="10">

    <tr>

    <th>Computer Name</th>

    <th>IP Address</th>

    <th>Status</th>

    </tr>

    {% for computer in computers %}

    <tr>

    <td>{{ computer.name }}</td>

    <td>{{ computer.ip_address }}</td>

    <td>{{ computer.status }}</td>

    </tr>

    {% endfor %}

    </table>

    <a href="/">Back to Dashboard</a>

    """, computers=computers)


# =========================================================
# 9. SECURITY EVENTS PAGE
# =========================================================

@app.route("/events")
@login_required
def events_page():

    events = get_recent_events()

    return render_template_string("""

    <h1>Security Events</h1>

    <table border="1" cellpadding="10">

    <tr>

    <th>Computer</th>

    <th>Event Type</th>

    <th>Severity</th>

    <th>Time</th>

    </tr>

    {% for event in events %}

    <tr>

    <td>{{ event.computer_name }}</td>

    <td>{{ event.event_type }}</td>

    <td>{{ event.severity }}</td>

    <td>{{ event.event_time }}</td>

    </tr>

    {% endfor %}

    </table>

    <a href="/">Back to Dashboard</a>

    """, events=events)


# =========================================================
# 10. INCIDENTS PAGE
# =========================================================

@app.route("/incidents")
@login_required
def incidents_page():

    incidents = get_incidents()

    return render_template_string("""

    <h1>Security Incidents</h1>

    <table border="1" cellpadding="10">

    <tr>

    <th>Title</th>

    <th>Severity</th>

    <th>Status</th>

    <th>Created</th>

    </tr>

    {% for incident in incidents %}

    <tr>

    <td>{{ incident.title }}</td>

    <td>{{ incident.severity }}</td>

    <td>{{ incident.status }}</td>

    <td>{{ incident.created_at }}</td>

    </tr>

    {% endfor %}

    </table>

    <a href="/">Back to Dashboard</a>

    """, incidents=incidents)


# =========================================================
# 11. REPORT PAGE
# =========================================================

@app.route("/report")
@login_required
def report_page():

    return render_template_string("""

    <h1>SentinelAI Reports</h1>

    <p>Security investigation reports will appear here.</p>

    <a href="/">Back to Dashboard</a>

    """)


# =========================================================
# 12. LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    logout_user()

    session.clear()

    return redirect(url_for("login"))


# =========================================================
# 13. START FLASK WEBSITE
# =========================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
