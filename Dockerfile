# The public demo (AGENT_GUARD_DEMO=1): "Try it" playground, a recorded attack, and the model evaluation.
# Read-only: the hook API and approvals are switched off. Built for Hugging Face Spaces (port 7860, user 1000),
# and runs anywhere Docker does:  docker build -t agent-guard-demo . && docker run -p 7860:7860 agent-guard-demo
FROM python:3.13-slim

RUN useradd -m -u 1000 user
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && rm -rf /root/.cache

USER user
ENV HOME=/home/user \
    AGENT_GUARD_DEMO=1 \
    PORT=7860 \
    PYTHONUNBUFFERED=1
EXPOSE 7860

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/api/health')"
CMD ["sh", "-c", "uvicorn agent_guard.app:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
