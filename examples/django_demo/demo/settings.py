"""Minimal settings for the loopback-only demo, without database state."""

from django.core.management.utils import get_random_secret_key

DEBUG = False
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
SECRET_KEY = get_random_secret_key()
ROOT_URLCONF = "demo.urls"
MIDDLEWARE = ["django.middleware.security.SecurityMiddleware"]
