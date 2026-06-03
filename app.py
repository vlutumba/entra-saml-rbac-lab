from flask import Flask, request, redirect, session, url_for, render_template
from onelogin.saml2.auth import OneLogin_Saml2_Auth
import os

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-secret")


def prepare_flask_request(req):
    url_data = req.form.copy()
    return {
        "https": "on" if req.scheme == "https" else "off",
        "http_host": req.host,
        "script_name": req.path,
        "server_port": req.environ.get("SERVER_PORT"),
        "get_data": req.args.copy(),
        "post_data": url_data,
    }


def init_saml_auth(req):
    auth = OneLogin_Saml2_Auth(
        prepare_flask_request(req),
        custom_base_path=os.path.join(os.getcwd(), "saml")
    )
    return auth


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login")
def login():
    auth = init_saml_auth(request)
    return redirect(auth.login())


@app.route("/acs", methods=["POST"])
def acs():
    auth = init_saml_auth(request)
    auth.process_response()
    errors = auth.get_errors()

    if errors:
        return f"SAML error: {errors}", 400

    if not auth.is_authenticated():
        return "User not authenticated", 401

    session["samlUserdata"] = auth.get_attributes()
    session["samlNameId"] = auth.get_nameid()
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    user_data = session.get("samlUserdata", {})
    if not user_data:
        return redirect(url_for("index"))

    return render_template("dashboard.html", user_data=user_data)


@app.route("/admin")
def admin():
    user_data = session.get("samlUserdata", {})
    groups = user_data.get("groups", [])

    if "IAM-Admins" not in groups:
        return "Access denied: IAM-Admins group required", 403

    return render_template("admin.html", user_data=user_data)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)