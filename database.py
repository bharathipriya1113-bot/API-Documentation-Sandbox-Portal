
import psycopg2

def get_db_connection():
    try:
        connection = psycopg2.connect(
            host="localhost",
            database="api_portal_db",
            user="postgres",
            password="1",
            port="5432"
        )
        return connection

    except Exception as error:
        print("Database Connection Error:", error)
        return None
