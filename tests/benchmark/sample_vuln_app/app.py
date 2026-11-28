"""Synthetic benchmark target for VulnMind AI integration testing (do not deploy)."""

import pickle
import subprocess


def get_user(cursor, request):
    user_id = request
    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")


def run_diag(cmd_input):
    return subprocess.run(cmd_input, shell=True, check=False)


def load_session(raw_bytes):
    return pickle.loads(raw_bytes)
