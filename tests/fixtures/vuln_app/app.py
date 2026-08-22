# ground_truth_app.py
from flask import Flask, request, render_template_string

app = Flask(__name__)

# Matrix of test routes: context, method, vulnerability state
ROUTES = [
    # Reflected in HTML Body
    ("/body/get/vuln", "GET", "<h1>Hello {{ name | safe }}</h1>", True),
    ("/body/get/safe", "GET", "<h1>Hello {{ name }}</h1>", False),
    ("/body/post/vuln", "POST", "<h1>Hello {{ name | safe }}</h1>", True),
    ("/body/post/safe", "POST", "<h1>Hello {{ name }}</h1>", False),
    
    # HTML Attribute Context
    ("/attr/get/vuln", "GET", '<input type="text" value="{{ q | safe }}">', True),
    ("/attr/get/safe", "GET", '<input type="text" value="{{ q }}">', False),
    
    # Inside <script> Tag Context
    ("/script/get/vuln", "GET", '<script>var data = "{{ id | safe }}";</script>', True),
    ("/script/get/safe", "GET", '<script>var data = {{ id | tojson }};</script>', False),
    
    # Event Handler Context
    ("/event/get/vuln", "GET", '<button onclick="console.log(\'{{ msg | safe }}\')">Click</button>', True),
    
    # Naive Filter (Blocklist Bypasses - e.g., strips <script> but not <ScRiPt>)
    ("/filter/get/partial", "GET", '<h1>Result: {{ val | safe }}</h1>', True),
]

@app.route("/body/get/vuln", methods=["GET"])
def body_get_vuln():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")

@app.route("/body/get/safe", methods=["GET"])
def body_get_safe():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)

@app.route("/body/post/vuln", methods=["POST"])
def body_post_vuln():
    name = request.form.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")

@app.route("/attr/get/vuln", methods=["GET"])
def attr_get_vuln():
    q = request.args.get("q", "")
    return render_template_string('<input type="text" value="' + q + '">')

@app.route("/script/get/vuln", methods=["GET"])
def script_get_vuln():
    user_id = request.args.get("id", "")
    return render_template_string('<script>var data = "' + user_id + '";</script>')

@app.route("/event/get/vuln", methods=["GET"])
def event_get_vuln():
    msg = request.args.get("msg", "")
    return render_template_string('<button onclick="alert(\'' + msg + '\')">Test</button>')

@app.route("/filter/get/partial", methods=["GET"])
def filter_get_partial():
    val = request.args.get("val", "").replace("<script>", "")  # Naive blocklist
    return render_template_string('<h1>Result: ' + val + '</h1>')
# --- DATASET FARMING: 20 EXTRA TPs ---
@app.route("/vuln/1", methods=["GET"])
def v1(): return render_template_string('<h1>' + request.args.get("p", "") + '</h1>')
@app.route("/vuln/2", methods=["GET"])
def v2(): return render_template_string('<b>' + request.args.get("p", "") + '</b>')
@app.route("/vuln/3", methods=["GET"])
def v3(): return render_template_string('<i>' + request.args.get("p", "") + '</i>')
@app.route("/vuln/4", methods=["GET"])
def v4(): return render_template_string('<u>' + request.args.get("p", "") + '</u>')
@app.route("/vuln/5", methods=["GET"])
def v5(): return render_template_string('<span>' + request.args.get("p", "") + '</span>')
@app.route("/vuln/6", methods=["GET"])
def v6(): return render_template_string('<div>' + request.args.get("p", "") + '</div>')
@app.route("/vuln/7", methods=["GET"])
def v7(): return render_template_string('<p>' + request.args.get("p", "") + '</p>')
@app.route("/vuln/8", methods=["GET"])
def v8(): return render_template_string('<a href="#">' + request.args.get("p", "") + '</a>')
@app.route("/vuln/9", methods=["GET"])
def v9(): return render_template_string('<li>' + request.args.get("p", "") + '</li>')
@app.route("/vuln/10", methods=["GET"])
def v10(): return render_template_string('<td>' + request.args.get("p", "") + '</td>')
@app.route("/vuln/11", methods=["GET"])
def v11(): return render_template_string('<h2>' + request.args.get("p", "") + '</h2>')
@app.route("/vuln/12", methods=["GET"])
def v12(): return render_template_string('<h3>' + request.args.get("p", "") + '</h3>')
@app.route("/vuln/13", methods=["GET"])
def v13(): return render_template_string('<h4>' + request.args.get("p", "") + '</h4>')
@app.route("/vuln/14", methods=["GET"])
def v14(): return render_template_string('<h5>' + request.args.get("p", "") + '</h5>')
@app.route("/vuln/15", methods=["GET"])
def v15(): return render_template_string('<h6>' + request.args.get("p", "") + '</h6>')
@app.route("/href/get/vuln", methods=["GET"])
def href_v(): return render_template_string('<a href="' + request.args.get("p", "") + '">x</a>')
@app.route("/src/get/vuln", methods=["GET"])
def src_v(): return render_template_string('<img src="' + request.args.get("p", "") + '">')
@app.route("/style/get/vuln", methods=["GET"])
def style_v(): return render_template_string('<div style="color:' + request.args.get("p", "") + '">x</div>')
@app.route("/event2/get/vuln", methods=["GET"])
def event2_v(): return render_template_string('<div onmouseover="' + request.args.get("p", "") + '">x</div>')
@app.route("/script2/get/vuln", methods=["GET"])
def script2_v(): return render_template_string('<script>var x="' + request.args.get("p", "") + '";</script>')

# --- DATASET FARMING: 5 NRs (Reflects but traps execution) ---
@app.route("/nr/1", methods=["GET"])
def nr1(): return render_template_string('<title>' + request.args.get("p", "") + '</title>')
@app.route("/nr/2", methods=["GET"])
def nr2(): return render_template_string('<!-- ' + request.args.get("p", "") + ' -->')
@app.route("/nr/3", methods=["GET"])
def nr3(): return render_template_string('<noscript>' + request.args.get("p", "") + '</noscript>')
@app.route("/nr/4", methods=["GET"])
def nr4(): return render_template_string('<textarea>' + request.args.get("p", "") + '</textarea>')
@app.route("/nr/5", methods=["GET"])
def nr5(): return render_template_string('<input type="hidden" value="' + request.args.get("p", "") + '">')

# --- DATASET FARMING: 5 EXTRA FPs ---
@app.route("/safe/1", methods=["GET"])
def s1(): return render_template_string('<h1>{{ p }}</h1>', p=request.args.get("p", ""))
@app.route("/safe/2", methods=["GET"])
def s2(): return render_template_string('<b>{{ p }}</b>', p=request.args.get("p", ""))
@app.route("/safe/3", methods=["GET"])
def s3(): return render_template_string('<i>{{ p }}</i>', p=request.args.get("p", ""))
@app.route("/safe/4", methods=["GET"])
def s4(): return render_template_string('<u>{{ p }}</u>', p=request.args.get("p", ""))
@app.route("/safe/5", methods=["GET"])
def s5(): return render_template_string('<span>{{ p }}</span>', p=request.args.get("p", ""))
# -------------------------------------------------------
# Extra TP routes: raw reflected HTML/body contexts
# -------------------------------------------------------
def make_extra_vuln_handler():
    def handler():
        p = request.args.get("p", "")
        return render_template_string("<div>" + p + "</div>")
    return handler


for i in range(16, 31):
    app.add_url_rule(
        f"/vuln/{i}",
        endpoint=f"extra_vuln_{i}",
        methods=["GET"],
        view_func=make_extra_vuln_handler(),
    )


# -------------------------------------------------------
# Extra FP routes: safely escaped output
# -------------------------------------------------------
def make_extra_safe_handler():
    def handler():
        p = request.args.get("p", "")
        return render_template_string("<div>{{ p }}</div>", p=p)
    return handler


for i in range(6, 16):
    app.add_url_rule(
        f"/safe/{i}",
        endpoint=f"extra_safe_{i}",
        methods=["GET"],
        view_func=make_extra_safe_handler(),
    )


# -------------------------------------------------------
# Extra Needs Review routes: ambiguous contexts
# These reflect input but often require manual confirmation
# because exploitability depends on breakout/context.
# -------------------------------------------------------
REVIEW_TEMPLATES = [
    "<title>{p}</title>",
    "<!-- {p} -->",
    "<textarea>{p}</textarea>",
    "<noscript>{p}</noscript>",
    "<input type='hidden' value='{p}'>",
    "<div data-x='{p}'></div>",
    "<option>{p}</option>",
    "<summary>{p}</summary>",
    "<details>{p}</details>",
    "<meta name='x' content='{p}'>",
]


def make_review_handler(template):
    def handler():
        p = request.args.get("p", "")
        return render_template_string(template.replace("{p}", p))
    return handler


for i, template in enumerate(REVIEW_TEMPLATES, start=1):
    app.add_url_rule(
        f"/review/{i}",
        endpoint=f"extra_review_{i}",
        methods=["GET"],
        view_func=make_review_handler(template),
    )
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)