# core/database_manager.py

import mysql.connector
from mysql.connector import Error

class DatabaseManager:
    def __init__(self, host, user, password, database):
        self.host = host
        self.user = user
        self.password = password
        self.database = database
        self.connection = None
        try:
            self.connection = mysql.connector.connect(
                host=self.host,
                user=self.user,
                password=self.password,
                database=self.database
            )
            if self.connection.is_connected():
                print("Successfully connected to the OSINT Profiler database.")
        except Error as e:
            print(f"Error while connecting to MySQL: {e}")

    def add_finding(self, suspect_id, finding_type, finding_value, source_url=""):
        """Inserts a new finding into the findings table."""
        if self.connection and self.connection.is_connected():
            cursor = self.connection.cursor()
            query = """
                INSERT INTO findings (suspect_id, finding_type, finding_value, source_url) 
                VALUES (%s, %s, %s, %s)
            """
            try:
                cursor.execute(query, (suspect_id, finding_type, finding_value, source_url))
                self.connection.commit()
            except Error as e:
                print(f"Error adding finding to database: {e}")
            finally:
                cursor.close()

    def get_connection(self):
        return self.connection