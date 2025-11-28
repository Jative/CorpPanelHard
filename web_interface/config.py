import os

class Config:
    """
    Конфигурация Flask-приложения и параметров подключения к БД.
    Можно переопределять через переменные окружения.
    """
    SECRET_KEY = os.environ.get('SECRET_KEY', 'secret_key')
    DB_HOST = os.environ.get('DB_HOST', 'localhost')
    DB_PORT = os.environ.get('DB_PORT', '5432')
    DB_NAME = os.environ.get('DB_NAME', 'lab2')
    DB_USER = os.environ.get('DB_USER', 'postgres')
    DB_PASSWORD = os.environ.get('DB_PASSWORD', 'postgres')
