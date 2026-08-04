from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

# Route 1 — True Positive (Vulnerable)
@app.route("/vuln")
def vuln():
    # Directly reflects user input into the DOM without sanitization
    name = request.args.get("name", "")
    return f"<h1>Hello, {name}</h1>"

# Route 2 — True Negative (Safe/False Positive Test)
@app.route("/safe")
def safe():
    # Uses markupsafe to HTML-escape the input before reflecting it
    name = escape(request.args.get("name", ""))
    return f"<h1>Hello, {name}</h1>"

if __name__ == "__main__":
    # Runs the server locally on port 5000
    app.run(host="127.0.0.1", port=5000)