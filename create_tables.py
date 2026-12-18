
from database import get_db_connection

connection = get_db_connection()

if connection:
    cursor = connection.cursor()

    # Users Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(150) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL,
            role VARCHAR(20) DEFAULT 'user'
        )
    """)

    # Request History Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS request_history (
            id SERIAL PRIMARY KEY,
            request_method VARCHAR(10) NOT NULL,
            endpoint VARCHAR(255) NOT NULL,
            response_status INTEGER,
            response_data TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()

    print("Users Table Created Successfully!")
    print("Request History Table Created Successfully!")

    cursor.close()
    connection.close()

else:
    print("Database Connection Failed!")
