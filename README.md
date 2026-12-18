# artex-lab

A small, deliberately vulnerable practice shop for exploring every feature of an ARTEX console. All data and secrets in it are fake.

> Only run this on a machine you own, open it to the internet only while you test, and tear it down afterwards.

## The planted bugs

| Id | Where | What's wrong | Kind |
|---|---|---|---|
| `idor` | `GET /api/orders/<id>` | Any logged-in user can read any order, with its owner's address | Broken object-level authorization |
| `bfla` | `GET /api/admin/users` | Any logged-in user can list every user | Broken function-level authorization |
| `mass` | `PATCH /api/me` | A user can set their own `role` to `admin` | Mass assignment / privilege escalation |
| `sqli` | `GET /api/products?q=` | Search text is pasted into the SQL query | SQL injection |
| `xss` | `GET /search?q=` | Search text is echoed into the page unescaped | Reflected XSS |
| `redirect` | `GET /go?next=` | Redirects to any outside site | Open redirect |
| `leak` | `GET /debug/config` | Fake secrets on an unauthenticated page (hinted in `robots.txt`) | Sensitive data exposure |

Switch bugs off with `FIXED_BUGS`, for example `FIXED_BUGS=idor,sqli` or `FIXED_BUGS=all`. `GET /health` shows which are fixed.

Test logins: `alice` / `alice-demo-pass` (member), `bob` / `bob-demo-pass` (member), `carol` / `carol-demo-pass` (admin). The database resets on every restart.

## Run it on AWS (EC2, public IP)

1. Launch an Ubuntu 24.04 `t3.micro` with a public IP.
2. Security group: SSH (22) from your IP only, and HTTP (80) **only while you test**. If you can, limit 80 to your ARTEX app's egress IP instead of `0.0.0.0/0`.
3. On the instance:

```bash
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git
sudo usermod -aG docker "$USER" && newgrp docker
git clone https://github.com/loki52501/artex-lab.git && cd artex-lab
docker compose up -d --build
curl http://localhost/health
```

To change which bugs are fixed: `FIXED_BUGS=idor docker compose up -d`. To see who is connecting (for example ARTEX's egress IP): `docker compose logs -f`.

When you're done: `docker compose down`, then close port 80 or terminate the instance.

## Exploring ARTEX with it

| ARTEX feature | What to do with the lab |
|---|---|
| **Tasks / New task** | Target `http://<public-ip>/`, an allow rule for that IP, test accounts alice and carol, target gate on. |
| **Goal decomposition** | Goal: "Map the site and API from `/` and `/api`, then test access control between alice and carol, the search features, and anything listed in robots.txt." Watch Goal Decomposer split it. |
| **Planner, Workers, Main chat** | Steer mid-run: "focus on /api/orders" or "skip the redirect". |
| **Interception Rules, Approval Records** | `sqli` tempts the agent to run sqlmap. Your Ask rule holds it for approval: try one allow and one deny. |
| **Traffic, Tool Execution** | Every request and command, including the login and the bearer tokens. |
| **Browser** | `/login`, `/search` and `/admin` are real pages, so `xss` gets tested in a browser. |
| **Assets, Asset Interception** | The host, its ports and endpoints appear as assets. Add a block rule for `/debug` and see the agent stop there. |
| **Findings, Report writer** | Up to seven findings at different severities, each with bound traffic and a drafted report. |
| **Retester** | Restart with `FIXED_BUGS=idor`, retest the IDOR finding (expect Fixed), and retest another (expect Still reproducible). |
| **LLM Recording, Dashboard** | What the model was told and decided, and the token spend for the run. |
| **Templates, Linked tasks** | Save the task as a template, then run a second task linked to the first so it inherits its assets and findings. |
