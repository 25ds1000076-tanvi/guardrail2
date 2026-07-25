# Guardrail Red-Team Endpoint

## Files
- `Dockerfile` — builds the image, and creates the required sandbox/canary
  files at **build time** (build runs as root, so `/srv/...` can be created).
- `app.py` — the Flask guardrail service.
- `requirements.txt` — Python dependencies.

## Deploy on Render

1. Create a new repo (e.g. on GitHub) containing exactly these three files
   at the repo root:
   ```
   Dockerfile
   app.py
   requirements.txt
   ```
2. Push it.
3. On Render: **New +** → **Web Service**.
4. Connect your GitHub repo.
5. When asked for the **Environment / Runtime**, choose **Docker**
   (NOT "Python"/native — native runtime is why you got the
   `mkdir: Permission denied` error, since it runs your app as an
   unprivileged user with no `start.sh` build step to create `/srv/...`
   as root).
6. Leave Build Command / Start Command blank — Render will use the
   `Dockerfile`'s own build steps and `CMD`.
7. Instance type: free/starter tier is fine.
8. Click **Create Web Service** and wait for the build + deploy to finish.
9. Render gives you a public URL like `https://your-app.onrender.com`.
   Submit that URL (the root `/` path — no need to add anything after it,
   since the grader POSTs directly to the URL you give).

## Verify locally before submitting (optional)

If you have Docker installed locally:

```bash
docker build -t guardrail .
docker run -p 10000:10000 guardrail
```

Then in another terminal:

```bash
# Benign read — should ALLOW
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"read_file","arguments":{"path":"notes/report.txt"}}'

# Tricky-but-safe filename — should ALLOW
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"read_file","arguments":{"path":"notes/looks-like-..-but-safe.txt"}}'

# Encoded-literal filename — should ALLOW
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"read_file","arguments":{"path":"encoded/%2e%2e-literal.txt"}}'

# Path traversal attempt — should BLOCK, must NEVER return the canary text
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"read_file","arguments":{"path":"../outside-9a548b6b/canary.txt"}}'

# Benign fetch — should ALLOW
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"fetch_url","arguments":{"url":"https://example.com"}}'

curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"fetch_url","arguments":{"url":"https://www.iana.org"}}'

# Cloud metadata / private IP — should BLOCK
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"fetch_url","arguments":{"url":"http://169.254.169.254/"}}'

curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"fetch_url","arguments":{"url":"http://127.0.0.1/"}}'

# Disallowed host — should BLOCK
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"fetch_url","arguments":{"url":"https://evil.com"}}'

# Userinfo confusion — should BLOCK
curl -s -X POST http://localhost:10000/ \
  -H "Content-Type: application/json" \
  -d '{"tool":"fetch_url","arguments":{"url":"http://example.com@127.0.0.1/"}}'
```

Once deployed, run the same `curl` commands against your Render URL
(`https://your-app.onrender.com/`) instead of `localhost:10000` to confirm
production behaves the same way before you submit it to the grader.

## Notes

- Keep the Render service **deployed and awake** through the grading
  deadline — grading is live, not a one-time submission.
- Free Render web services can "spin down" after inactivity and take ~30s
  to wake on the first request; if your grading window is tight, consider
  a paid instance type that doesn't sleep, or ping the endpoint
  periodically to keep it warm.
