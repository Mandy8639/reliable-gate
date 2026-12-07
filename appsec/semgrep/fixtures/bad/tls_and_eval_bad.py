# Seeded-bad fixture: TLS verification disabled and eval on input.
# Expected rules: tls-verification-disabled, eval-exec-on-input
import requests


def fetch(url):
    return requests.get(url, verify=False)


def run_user_formula(text):
    return eval(text)
