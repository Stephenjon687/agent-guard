"""Assemble the Hugging Face Space folder (dist/hf-space) from this repo.

    python deploy/make_space.py

A Space is its own git repo whose README.md must start with the Space settings, so we copy in just
what the Docker image needs and use deploy/huggingface/README.md as its README.
"""

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "hf-space"


def main() -> None:
    if OUT.exists():
        for child in OUT.iterdir():  # keep OUT/.git if the Space repo was cloned here
            if child.name != ".git":
                shutil.rmtree(child) if child.is_dir() else child.unlink()
    OUT.mkdir(parents=True, exist_ok=True)
    for name in ("Dockerfile", ".dockerignore", "pyproject.toml", "LICENSE"):
        shutil.copy2(ROOT / name, OUT / name)
    shutil.copy2(ROOT / "deploy" / "huggingface" / "README.md", OUT / "README.md")
    shutil.copytree(ROOT / "src", OUT / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (OUT / ".gitattributes").write_text("*.joblib filter=lfs diff=lfs merge=lfs -text\n")
    print(f"Space files are in {OUT}")


if __name__ == "__main__":
    main()
