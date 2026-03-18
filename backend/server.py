import jwt, datetime, os
from flask import Flask, request
from flask_mysqldb import MySQL


server = Flask(__name__)
mysql = MySQL(server)
server.config['MYSQL_HOST'] = os.environ.get('MYSQL_HOST')
server.config['MYSQL_USER'] = os.environ.get('MYSQL_USER')
server.config['MYSQL_PASSWORD'] = os.environ.get('MYSQL_PASSWORD')
server.config['MYSQL_DB'] = os.environ.get('MYSQL_DB')
server.config['MYSQL_PORT'] = os.environ.get('MYSQL_PORT')

# print(server.config['MYSQL_HOST'])

@server.route("/login", methods=["POST"])
def login():
    auth = request.authorization

    if not auth:
        return "Missing credentials", 401
    
    cur = mysql.connection.cursor()
    res = cur.execute(
        "SELECT email, password FROM users WHERE username = %s", (auth.username,)
                )
    if res > 0:
        user_row = cur.fetchone()
        print( user_row)
        email = user_row[0]
        password = user_row[1]

        if auth.password != password or auth.username != email:
            return "Invalid credentials", 401

        return create_jwt(auth.username, os.environ.get('JWT_SECRET'), True)
    else:
        return "Invalid credentials", 401
    

@server.route("/validate", methods=["POST"])
def validate():
    token = request.headers.get("Authorization")
    if not token:
        return "Missing token", 401
    
    token = token.split(" ")[1]  # Remove "Bearer " prefix
    
    try:
        decoded = jwt.decode(token, os.environ.get('JWT_SECRET'), algorithms=["HS256"])
        return decoded, 200
    except jwt.ExpiredSignatureError:
        return "Token has expired", 401
    except jwt.InvalidTokenError:
        return "Invalid token", 401
    
def create_jwt(username, secret, authz):
    return jwt.encode(
        {
            "username": username,
            "admin": authz,
            "exp": datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(days=1),
            "iat": datetime.datetime.now(tz=datetime.timezone.utc)
        },
        secret,
        algorithm="HS256",
    )

if __name__ == "__main__":    
    # print(__name__)
    server.run(host="0.0.0.0", port=5000)