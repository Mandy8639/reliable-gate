# Clean fixture: the safe counterpart of every seeded-bad pattern.
# This file must produce ZERO findings from rules.yml.
import json
import os

import requests
import yaml

API_KEY = os.environ["APP_API_KEY"]
DB_PASSWORD = os.environ.get("APP_DB_PASSWORD", "")


def restore_session(blob):
    return json.loads(blob)


def load_settings(text):
    return yaml.safe_load(text)


def load_settings_explicit(text):
    return yaml.load(text, Loader=yaml.SafeLoader)


def fetch(url):
    return requests.get(url, timeout=10)


def fetch_verified(url):
    return requests.post(url, verify=True, timeout=10)


def parse_count(text):
    return int(text)
