from pathlib import Path


def test_project_skeleton_exists():
    root = Path(__file__).resolve().parent.parent
    expected = [
        "app.py",
        "requirements.txt",
        ".env.example",
        ".gitignore",
        "llm/__init__.py",
        "targets/__init__.py",
        "attacks/__init__.py",
        "attacks/payloads",
        "judge/__init__.py",
        "scoring/__init__.py",
        "report/__init__.py",
    ]
    for rel in expected:
        assert (root / rel).exists(), f"Missing expected path: {rel}"
