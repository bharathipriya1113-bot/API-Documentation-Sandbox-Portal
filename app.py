
from flask import (
    Flask, jsonify, render_template, request,
    redirect, url_for, session
)
import os
from flask_cors import CORS
from flask_swagger_ui import get_swaggerui_blueprint
from database import get_db_connection
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps

import json

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False

CORS(app)


# ---------------------------------
# LOGIN ACCESS CONTROL
# ---------------------------------

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return jsonify({
                "status": "error",
                "message": "Please login first"
            }), 401

        return function(*args, **kwargs)

    return wrapper


# ---------------------------------
# ADMIN ACCESS CONTROL
# ---------------------------------

def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return jsonify({
                "status": "error",
                "message": "Please login first"
            }), 401

        if session.get("user_role") != "admin":
            return jsonify({
                "status": "error",
                "message": "Admin access only"
            }), 403

        return function(*args, **kwargs)

    return wrapper


# ---------------------------------
# SWAGGER CONFIGURATION
# ---------------------------------

SWAGGER_URL = "/api/docs"
API_URL = "/api/openapi.json"

swagger_blueprint = get_swaggerui_blueprint(
    SWAGGER_URL,
    API_URL,
    config={
        "app_name": "API Documentation and Sandbox Portal"
    }
)

app.register_blueprint(
    swagger_blueprint,
    url_prefix=SWAGGER_URL
)


# ---------------------------------
# HOME
# ---------------------------------

@app.route("/")
def home():
    return redirect(url_for("login"))


# ---------------------------------
# USER LOGIN
# ---------------------------------

@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if request.method == "POST":

        email = request.form.get("email")
        password = request.form.get("password")

        connection = get_db_connection()

        if connection:

            cursor = connection.cursor()

            try:
                cursor.execute(
                    """
                    SELECT id, name, email, password, role
                    FROM users
                    WHERE email = %s
                    """,
                    (email,)
                )

                user = cursor.fetchone()

                if user and check_password_hash(user[3], password):

                    session.clear()

                    session["user_id"] = user[0]
                    session["user_name"] = user[1]
                    session["user_role"] = user[4]

                    return redirect(url_for("dashboard"))

                error = "Invalid Email or Password"

            except Exception as e:
                error = "Login Error: " + str(e)

            finally:
                cursor.close()
                connection.close()

        else:
            error = "Database Connection Failed"

    return render_template("login.html", error=error)


# ---------------------------------
# USER REGISTRATION
# ---------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    error = None

    if request.method == "POST":

        name = request.form.get("name")
        email = request.form.get("email")
        password = request.form.get("password")
        confirm_password = request.form.get("confirm_password")

        if not name or not email or not password:
            error = "All fields are required"

        elif password != confirm_password:
            error = "Passwords do not match"

        else:

            hashed_password = generate_password_hash(password)

            connection = get_db_connection()

            if connection:

                cursor = connection.cursor()

                try:
                    cursor.execute(
                        """
                        INSERT INTO users
                        (name, email, password, role)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (name, email, hashed_password, "user")
                    )

                    connection.commit()

                    return redirect(url_for("login"))

                except Exception:
                    connection.rollback()
                    error = "Email already exists or registration failed"

                finally:
                    cursor.close()
                    connection.close()

            else:
                error = "Database Connection Failed"

    return render_template("register.html", error=error)


# ---------------------------------
# LOGOUT
# ---------------------------------

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# ---------------------------------
# MAIN DASHBOARD
# ---------------------------------

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("dashboard.html")


# ---------------------------------
# API DOCUMENTATION
# ---------------------------------

@app.route("/documentation")
def documentation():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = get_db_connection()

    if connection:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT title, endpoint, method, description,
                   parameters, response_format
            FROM api_documentation
            ORDER BY id DESC
        """)

        records = cursor.fetchall()

        api_docs = []

        for row in records:
            api_docs.append({
                "title": row[0],
                "endpoint": row[1],
                "method": row[2],
                "description": row[3],
                "parameters": row[4],
                "response_format": row[5]
            })

        cursor.close()
        connection.close()

        return render_template(
            "documentation.html",
            api_docs=api_docs
        )

    return "Database Connection Failed", 500

@app.route("/explorer")
def explorer():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("explorer.html")


# ---------------------------------
# SANDBOX TESTING
# ---------------------------------

@app.route("/sandbox")
def sandbox():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("sandbox.html")


# ---------------------------------
# ADMIN DASHBOARD
# ---------------------------------

@app.route("/admin")
@admin_required
def admin():

    return render_template("admin.html")


# ---------------------------------
# REQUEST HISTORY PAGE
# ---------------------------------

@app.route("/history")
def history():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("history.html")


# ---------------------------------
# SAVE REQUEST HISTORY
# ---------------------------------

@app.route("/api/history", methods=["POST"])
@login_required
def save_history():

    data = request.get_json(silent=True) or {}

    method = data.get("method")
    endpoint = data.get("endpoint")
    status = data.get("status")
    response_data = data.get("response")

    if not method or not endpoint:
        return jsonify({
            "status": "error",
            "message": "Method and endpoint are required"
        }), 400

    connection = get_db_connection()

    if connection:

        cursor = connection.cursor()

        try:
            cursor.execute(
                """
                INSERT INTO request_history
                (request_method, endpoint, response_status, response_data)
                VALUES (%s, %s, %s, %s)
                """,
                (
                    method,
                    endpoint,
                    status,
                    json.dumps(response_data)
                )
            )

            connection.commit()

            return jsonify({
                "status": "success",
                "message": "Request History Saved Successfully"
            })

        except Exception as error:

            connection.rollback()

            return jsonify({
                "status": "error",
                "message": str(error)
            }), 500

        finally:
            cursor.close()
            connection.close()

    return jsonify({
        "status": "error",
        "message": "Database Connection Failed"
    }), 500


# ---------------------------------
# GET REQUEST HISTORY
# ---------------------------------

@app.route("/api/history", methods=["GET"])
@login_required
def get_history():

    connection = get_db_connection()

    if connection:

        cursor = connection.cursor()

        try:
            cursor.execute(
                """
                SELECT id, request_method, endpoint,
                       response_status, response_data, created_at
                FROM request_history
                ORDER BY id DESC
                """
            )

            records = cursor.fetchall()

            history_data = []

            for row in records:

                history_data.append({
                    "id": row[0],
                    "method": row[1],
                    "endpoint": row[2],
                    "status": row[3],
                    "response": row[4],
                    "created_at": row[5].isoformat() if row[5] else None
                })

            return jsonify(history_data)

        finally:
            cursor.close()
            connection.close()

    return jsonify({
        "status": "error",
        "message": "Database Connection Failed"
    }), 500


# ---------------------------------
# HEALTH CHECK API
# ---------------------------------

@app.route("/api/health", methods=["GET"])
def health():

    return jsonify({
        "status": "success",
        "message": "API Documentation and Sandbox Portal is Running!"
    })


# ---------------------------------
# ADMIN STATISTICS API
# ---------------------------------

@app.route("/api/admin/stats", methods=["GET"])
@admin_required
def admin_stats():

    connection = get_db_connection()

    if connection:

        cursor = connection.cursor()

        try:
            cursor.execute("SELECT COUNT(*) FROM users")
            total_users = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM request_history")
            total_requests = cursor.fetchone()[0]

            return jsonify({
                "status": "success",
                "total_users": total_users,
                "total_requests": total_requests
            })

        except Exception as error:

            return jsonify({
                "status": "error",
                "message": str(error)
            }), 500

        finally:
            cursor.close()
            connection.close()

    return jsonify({
        "status": "error",
        "message": "Database Connection Failed"
    }), 500


# ---------------------------------
# ADMIN - VIEW ALL USERS
# ---------------------------------

@app.route("/api/admin/users", methods=["GET"])
@admin_required
def get_all_users():

    connection = get_db_connection()

    if connection:

        cursor = connection.cursor()

        try:
            cursor.execute(
                """
                SELECT id, name, email, role
                FROM users
                ORDER BY id DESC
                """
            )

            records = cursor.fetchall()

            users = []

            for row in records:

                users.append({
                    "id": row[0],
                    "name": row[1],
                    "email": row[2],
                    "role": row[3]
                })

            return jsonify({
                "status": "success",
                "users": users
            })

        except Exception as error:

            return jsonify({
                "status": "error",
                "message": str(error)
            }), 500

        finally:
            cursor.close()
            connection.close()

    return jsonify({
        "status": "error",
        "message": "Database Connection Failed"
    }), 500


# ---------------------------------
# ADMIN - UPDATE USER ROLE
# ---------------------------------

@app.route("/api/admin/users/<int:user_id>/role", methods=["PUT"])
@admin_required
def update_user_role(user_id):

    data = request.get_json(silent=True) or {}

    new_role = data.get("role")

    if new_role not in ["admin", "user"]:
        return jsonify({
            "status": "error",
            "message": "Role must be admin or user"
        }), 400

    # Admin cannot change their own role
    if user_id == session.get("user_id"):
        return jsonify({
            "status": "error",
            "message": "You cannot change your own role"
        }), 403

    connection = get_db_connection()

    if connection:

        cursor = connection.cursor()

        try:
            cursor.execute(
                "SELECT id, role FROM users WHERE id = %s",
                (user_id,)
            )

            target_user = cursor.fetchone()

            if not target_user:
                return jsonify({
                    "status": "error",
                    "message": "User not found"
                }), 404

            old_role = target_user[1]

            # Do not remove the last admin
            if old_role == "admin" and new_role == "user":

                cursor.execute(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin'"
                )

                admin_count = cursor.fetchone()[0]

                if admin_count <= 1:
                    return jsonify({
                        "status": "error",
                        "message": "Cannot remove the last admin account"
                    }), 400

            cursor.execute(
                """
                UPDATE users
                SET role = %s
                WHERE id = %s
                """,
                (new_role, user_id)
            )

            connection.commit()

            return jsonify({
                "status": "success",
                "message": "User role updated successfully",
                "user_id": user_id,
                "new_role": new_role
            }), 200

        except Exception as error:

            connection.rollback()

            return jsonify({
                "status": "error",
                "message": str(error)
            }), 500

        finally:
            cursor.close()
            connection.close()

    return jsonify({
        "status": "error",
        "message": "Database Connection Failed"
    }), 500


# ---------------------------------
# OPENAPI DOCUMENTATION
# ---------------------------------

@app.route("/api/openapi.json", methods=["GET"])
def openapi():

    return jsonify({
        "openapi": "3.0.0",

        "info": {
            "title": "API Documentation and Sandbox Portal",
            "version": "1.0.0",
            "description": "API Documentation and Testing Portal"
        },

        "paths": {

            "/api/health": {
                "get": {
                    "summary": "Check API Status"
                }
            },

            "/api/history": {
                "get": {
                    "summary": "Get Request History"
                },
                "post": {
                    "summary": "Save Request History"
                }
            },

            "/api/admin/stats": {
                "get": {
                    "summary": "Get Admin Statistics"
                }
            },

            "/api/admin/users": {
                "get": {
                    "summary": "Get All Registered Users"
                }
            },

            "/api/admin/users/{user_id}/role": {
                "put": {
                    "summary": "Update User Role"
                }
            }

        }
    })


# ---------------------------------
# SANDBOX CRUD APIs
# ---------------------------------

@app.route("/api/sandbox/items", methods=["GET"])
@login_required
def get_sandbox_items():

    try:
        conn = get_db_connection()

        if not conn:
            return jsonify({
                "status": "error",
                "message": "Database Connection Failed"
            }), 500

        cur = conn.cursor()

        cur.execute("""
            SELECT id, name, description, created_at
            FROM sandbox_items
            ORDER BY id
        """)

        rows = cur.fetchall()

        items = []

        for row in rows:
            items.append({
                "id": row[0],
                "name": row[1],
                "description": row[2],
                "created_at": row[3].isoformat() if row[3] else None
            })

        cur.close()
        conn.close()

        return jsonify({
            "status": "success",
            "items": items
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


@app.route("/api/sandbox/items", methods=["POST"])
@login_required
def create_sandbox_item():

    data = request.get_json(silent=True) or {}

    name = data.get("name")
    description = data.get("description", "")

    if not name:
        return jsonify({
            "status": "error",
            "message": "Name is required"
        }), 400

    try:
        conn = get_db_connection()

        if not conn:
            return jsonify({
                "status": "error",
                "message": "Database Connection Failed"
            }), 500

        cur = conn.cursor()

        cur.execute("""
            INSERT INTO sandbox_items (name, description)
            VALUES (%s, %s)
            RETURNING id
        """, (name, description))

        item_id = cur.fetchone()[0]

        conn.commit()
        cur.close()
        conn.close()

        return jsonify({
            "status": "success",
            "message": "Sandbox item created",
            "id": item_id
        }), 201

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


@app.route("/api/sandbox/items/<int:item_id>", methods=["PUT"])
@login_required
def update_sandbox_item(item_id):

    data = request.get_json(silent=True) or {}

    name = data.get("name")
    description = data.get("description", "")

    if not name:
        return jsonify({
            "status": "error",
            "message": "Name is required"
        }), 400

    try:
        conn = get_db_connection()

        if not conn:
            return jsonify({
                "status": "error",
                "message": "Database Connection Failed"
            }), 500

        cur = conn.cursor()

        cur.execute("""
            UPDATE sandbox_items
            SET name = %s, description = %s
            WHERE id = %s
            RETURNING id
        """, (name, description, item_id))

        updated = cur.fetchone()

        conn.commit()
        cur.close()
        conn.close()

        if not updated:
            return jsonify({
                "status": "error",
                "message": "Item not found"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Sandbox item updated"
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


@app.route("/api/sandbox/items/<int:item_id>", methods=["DELETE"])
@login_required
def delete_sandbox_item(item_id):

    try:
        conn = get_db_connection()

        if not conn:
            return jsonify({
                "status": "error",
                "message": "Database Connection Failed"
            }), 500

        cur = conn.cursor()

        cur.execute("""
            DELETE FROM sandbox_items
            WHERE id = %s
            RETURNING id
        """, (item_id,))

        deleted = cur.fetchone()

        conn.commit()
        cur.close()
        conn.close()

        if not deleted:
            return jsonify({
                "status": "error",
                "message": "Item not found"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Sandbox item deleted"
        }), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500


# ---------------------------------
# RUN APPLICATION
# ---------------------------------

# ==========================================
# API DOCUMENTATION MANAGEMENT
# ==========================================

@app.route("/api/admin/documentation", methods=["GET"])
@admin_required
def get_api_documentation():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, title, endpoint, method, description,
               parameters, response_format, created_at
        FROM api_documentation
        ORDER BY id DESC
    """)

    rows = cursor.fetchall()

    documentation = []
    for row in rows:
        documentation.append({
            "id": row[0],
            "title": row[1],
            "endpoint": row[2],
            "method": row[3],
            "description": row[4],
            "parameters": row[5],
            "response_format": row[6],
            "created_at": str(row[7]) if row[7] else None
        })

    cursor.close()
    conn.close()

    return jsonify(documentation)


@app.route("/api/admin/documentation", methods=["POST"])
@admin_required
def add_api_documentation():
    data = request.get_json()

    if not data or not data.get("title") or not data.get("endpoint") or not data.get("method"):
        return jsonify({
            "status": "error",
            "message": "Title, endpoint and method are required"
        }), 400

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO api_documentation
        (title, endpoint, method, description, parameters, response_format)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING id
    """, (
        data["title"],
        data["endpoint"],
        data["method"],
        data.get("description", ""),
        data.get("parameters", ""),
        data.get("response_format", "")
    ))

    new_id = cursor.fetchone()[0]
    conn.commit()

    cursor.close()
    conn.close()

    return jsonify({
        "status": "success",
        "message": "API Documentation added successfully",
        "id": new_id
    }), 201


@app.route("/api/admin/documentation/<int:doc_id>", methods=["PUT"])
@admin_required
def update_api_documentation(doc_id):
    data = request.get_json()

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE api_documentation
        SET title=%s, endpoint=%s, method=%s,
            description=%s, parameters=%s, response_format=%s
        WHERE id=%s
    """, (
        data.get("title"),
        data.get("endpoint"),
        data.get("method"),
        data.get("description", ""),
        data.get("parameters", ""),
        data.get("response_format", ""),
        doc_id
    ))

    updated = cursor.rowcount
    conn.commit()

    cursor.close()
    conn.close()

    if updated == 0:
        return jsonify({
            "status": "error",
            "message": "Documentation not found"
        }), 404

    return jsonify({
        "status": "success",
        "message": "API Documentation updated successfully"
    })


@app.route("/api/admin/documentation/<int:doc_id>", methods=["DELETE"])
@admin_required
def delete_api_documentation(doc_id):
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM api_documentation WHERE id=%s",
        (doc_id,)
    )

    deleted = cursor.rowcount
    conn.commit()

    cursor.close()
    conn.close()

    if deleted == 0:
        return jsonify({
            "status": "error",
            "message": "Documentation not found"
        }), 404

    return jsonify({
        "status": "success",
        "message": "API Documentation deleted successfully"
    })

if __name__ == "__main__":
    

    app.run(debug=True)
    
