# Seeded-bad fixture: unsafe deserialization of untrusted bytes.
# Expected rules: unsafe-deserialization-pickle, unsafe-yaml-load
import pickle

import yaml


def restore_session(blob):
    return pickle.loads(blob)


def load_settings(text):
    return yaml.load(text)
