# Deploying the public demo

The demo is the same app in read-only **demo mode** (`AGENT_GUARD_DEMO=1`). It has three parts:

- **Try it:** paste any text and watch each stage (clean-up, chunk scores, feature contributions, verdict). Then
  see what a hijacked AI would try next, decided by the real policy engine with and without the ML layer.
- **Recorded attack:** a session replayed through the real service when the server starts.
- **Model evaluation:** the full test report.

In demo mode, every endpoint that changes state (the hook API, approvals, lockdown release) returns 403.
`/api/demo/analyze` is capped at 20,000 characters and 30 requests per minute per visitor. Nothing is stored
except the in-memory recorded session.

## Run it locally with Docker

```powershell
docker build -t agent-guard-demo .
docker run --rm -p 7860:7860 agent-guard-demo        # then open http://localhost:7860
```

## Render (free, runs the real backend)

The repo includes a `render.yaml` Blueprint, so Render knows how to build and run the demo.

1. The code is on GitHub: https://github.com/Stephenjon687/agent-guard
2. Sign up at render.com with **Sign in with GitHub**, and give Render access to the `agent-guard` repo.
3. Click **New → Blueprint** and pick the repo. Render reads `render.yaml`: a Docker web service on the
   **Free** plan with `AGENT_GUARD_DEMO=1`. When it asks for `AGENT_GUARD_REPO_URL`, enter your GitHub repo
   URL (this shows the "Code on GitHub" button). Click **Apply**.
   Alternatively: **New → Web Service**, pick the repo, keep the Docker runtime, choose **Free**, and add the
   environment variable `AGENT_GUARD_DEMO` = `1` yourself.
4. The first build takes a few minutes. The site is then at `https://agent-guard-demo.onrender.com` (or a
   similar name). Every push to `main` redeploys it.

Free plan notes: the service sleeps after 15 minutes without visitors and takes about a minute to wake up, so
open the link once before you present or send it to someone. The demo keeps no data, so restarts don't lose
anything.
