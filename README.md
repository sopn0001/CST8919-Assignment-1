# CST8919 Assignment 1: Securing and Monitoring an Authenticated Flask App

Auth0-authenticated Flask app deployed to Azure App Service, with structured
activity logging, KQL detection for excessive `/protected` access, and Azure
Monitor alerts.

Combines:
- [Lab 1](https://github.com/sopn0001/CST8919-Lab-1) — Auth0 SSO
- [Lab 2](https://github.com/sopn0001/CST8919-Lab-2) — Azure Monitor + KQL

---

## CST8919 DevOps - Security and Compliance

**Student Name**: IDRIS JOVIAL SOP NWABO

**Student ID**: 041199877

**Semester**: Spring 2026

---

## Demo Video

**YouTube:** [Watch here](https://www.youtube.com/watch?v=0vxch8uSoa8)

---

## Deployed Environment

| Resource | Name |
|----------|------|
| Live app | https://cst8919-a1-sopn0001.azurewebsites.net |
| Resource group | `CST8919-Assignment-1` (canadacentral) |
| App Service | `cst8919-a1-sopn0001` (Linux, Python 3.12, B1) |
| Log Analytics workspace | `cst8919-a1-law` |
| Diagnostic setting | `cst8919-a1-diag` → `AppServiceConsoleLogs`, `AppServiceHTTPLogs`, `AppServiceAppLogs` |
| Action Group | `cst8919-a1-email` → sopn0001@algonquinlive.com |
| Alert rule | `Excessive-Protected-Access` (severity 3, 15 min window, 5 min frequency) |

---

## What I Learned

- How to emit structured Auth0 login and protected-route logs that Azure can
  ingest via `AppServiceConsoleLogs`.
- How to write KQL that groups by `user_id` and detects excessive access in a
  sliding time window.
- How identity (Auth0) and observability (Azure Monitor) work together in a
  DevSecOps workflow.

## Challenges

- Console logs can take a few minutes to appear in Log Analytics after
  diagnostic settings are enabled.
- Auth0 login is browser/cookie based, so generating authenticated traffic for
  the alert requires repeated browser hits to `/protected` (not only REST Client).
- In-memory Auth0 session stores require a single Gunicorn worker so login
  state survives across requests on App Service.

---

## Project Structure

```
.
├── app.py              # Flask app with Auth0 routes + structured logging
├── auth.py             # Auth0 ServerClient configuration
├── requirements.txt    # Python dependencies
├── .env.example        # Environment variable template (no secrets)
├── startup.txt         # Azure App Service startup command
├── test-app.http       # REST Client tests (valid + unauthorized)
├── static/style.css
├── templates/
│   ├── index.html
│   ├── profile.html
│   └── protected.html
└── README.md
```

---

## Logging Design

The app writes structured messages to **stdout** (picked up by Azure
`AppServiceConsoleLogs.ResultDescription`):

| Event | Level | Example |
|-------|-------|---------|
| Successful Auth0 login | `info` | `LOGIN_SUCCESS timestamp=... user_id=auth0\|123 email=user@example.com ip=...` |
| Access to `/protected` | `info` | `PROTECTED_ACCESS timestamp=... user_id=... email=... ip=... route=/protected` |
| Unauthenticated access | `warning` | `UNAUTHORIZED_ACCESS timestamp=... user_id=anonymous email=none ip=... route=/protected` |

Detection focuses on `PROTECTED_ACCESS` lines so alerts measure authenticated
abuse of a sensitive endpoint, not anonymous redirects.

---

## Local Development

### 1. Configure Auth0

1. Open the [Auth0 Dashboard](https://manage.auth0.com/).
2. Use your existing Regular Web Application (from Lab 1) or create one.
3. Set application URLs for local development:
   - **Allowed Callback URLs:** `http://localhost:3000/callback`
   - **Allowed Logout URLs:** `http://localhost:3000`
   - **Allowed Web Origins:** `http://localhost:3000`

### 2. Environment variables

```bash
cp .env.example .env
```

Fill in `AUTH0_DOMAIN`, `AUTH0_CLIENT_ID`, `AUTH0_CLIENT_SECRET`, and generate
`AUTH0_SECRET`:

```bash
openssl rand -hex 32
```

Keep `APP_BASE_URL=http://localhost:3000` and `SESSION_COOKIE_SECURE=false`
for local HTTP.

### 3. Install and run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://localhost:3000 — log in with Auth0, then visit `/protected`.

Use `test-app.http` with the VS Code REST Client extension to hit `/health` and
simulate unauthorized `/protected` access.

---

## Azure Deployment

### 1. Create / reuse resources (from Lab 2)

1. **Log Analytics Workspace** (same region as the web app).
2. **App Service** (Python 3.12, Linux recommended).

### 2. Configure Auth0 for Azure

In Auth0 Application Settings, **add** (do not replace) your Azure URLs:

- **Allowed Callback URLs:** `https://YOUR-APP-NAME.azurewebsites.net/callback`
- **Allowed Logout URLs:** `https://YOUR-APP-NAME.azurewebsites.net`
- **Allowed Web Origins:** `https://YOUR-APP-NAME.azurewebsites.net`

### 3. Configure App Service application settings

In App Service → **Configuration → Application settings**, set:

| Name | Value |
|------|-------|
| `AUTH0_DOMAIN` | your Auth0 domain |
| `AUTH0_CLIENT_ID` | your client id |
| `AUTH0_CLIENT_SECRET` | your client secret |
| `AUTH0_SECRET` | long random secret |
| `APP_BASE_URL` | `https://YOUR-APP-NAME.azurewebsites.net` |
| `SESSION_COOKIE_SECURE` | `true` |

### 4. Deploy

**Option A – GitHub Deployment Center**

1. Push this repo to GitHub.
2. App Service → Deployment Center → connect the repository.
3. Startup Command (Configuration → General settings):

   ```
   gunicorn --bind=0.0.0.0:8000 --timeout 600 --workers 1 app:app
   ```

**Option B – Azure CLI**

```bash
az webapp up --name YOUR-APP-NAME --resource-group YOUR-RG --runtime "PYTHON:3.12"
az webapp config set --name YOUR-APP-NAME --resource-group YOUR-RG \
  --startup-file "gunicorn --bind=0.0.0.0:8000 --timeout 600 --workers 1 app:app"
```

Then set the application settings listed above (`az webapp config appsettings set ...`).

### 5. Enable diagnostic logging

App Service → **Monitoring → Diagnostic settings** → Add diagnostic setting:

| Log type | Purpose |
|----------|---------|
| `AppServiceConsoleLogs` | **Required** — captures login / protected / unauthorized logs |
| `AppServiceHTTPLogs` | Optional — HTTP request metadata |

Send logs to your Log Analytics workspace.

### 6. Generate test traffic

1. Open the Azure site, complete Auth0 login.
2. Refresh `/protected` **11+ times within 15 minutes** (same user).
3. Optionally use `test-app.http` to generate `UNAUTHORIZED_ACCESS` lines.

---

## KQL Queries

### Protected access exploration

```kql
AppServiceConsoleLogs
| where TimeGenerated > ago(1h)
| where ResultDescription contains "PROTECTED_ACCESS"
| project TimeGenerated, ResultDescription
| order by TimeGenerated desc
```

### Excessive `/protected` access (assignment requirement)

Identifies any user who accessed `/protected` more than **10 times** in the
past **15 minutes**, showing `user_id`, last timestamp, and access count:

```kql
AppServiceConsoleLogs
| where TimeGenerated > ago(15m)
| where ResultDescription contains "PROTECTED_ACCESS"
| extend user_id = extract(@"user_id=([^\s]+)", 1, ResultDescription)
| extend email = extract(@"email=([^\s]+)", 1, ResultDescription)
| summarize AccessCount = count(), timestamp = max(TimeGenerated) by user_id, email
| where AccessCount > 10
| project user_id, timestamp, AccessCount, email
| order by AccessCount desc
```

**Explanation:** Filters console logs to `PROTECTED_ACCESS`, extracts identity
fields from the structured message, aggregates per user over 15 minutes, and
keeps only users above the threshold of 10.

### Alert rule query (returns a row when any user exceeds the threshold)

```kql
AppServiceConsoleLogs
| where TimeGenerated > ago(15m)
| where ResultDescription contains "PROTECTED_ACCESS"
| extend user_id = extract(@"user_id=([^\s]+)", 1, ResultDescription)
| summarize AccessCount = count() by user_id
| where AccessCount > 10
```

### Optional — unauthorized attempts

```kql
AppServiceConsoleLogs
| where TimeGenerated > ago(1h)
| where ResultDescription contains "UNAUTHORIZED_ACCESS"
| project TimeGenerated, ResultDescription
| order by TimeGenerated desc
```

---

## Alert Rule Configuration

| Setting | Value |
|---------|-------|
| Scope | Your Log Analytics workspace |
| Signal | Custom log search (alert KQL query above) |
| Measure | Table rows |
| Threshold | Greater than **0** (any user over the limit produces ≥1 row) |
| Aggregation granularity | **15 minutes** |
| Evaluation frequency | **1 minute** (or 5 minutes) |
| Severity | **3 (Low)** |
| Action | Action group with **email** notification |

When the exploration query already filters `AccessCount > 10`, alerting on
**Table rows > 0** fires as soon as any user crosses the threshold.

---

## Reflection (for demo)

**What worked:** Combining Auth0 identity claims (`sub`, `email`) with structured
stdout logs made KQL extraction reliable and tied alerts to a real user id.

**What I'd improve:** Replace in-memory Auth0 stores with Redis for multi-worker
scale-out, add rate limiting at the app layer in addition to monitoring alerts,
and forward client IP more consistently behind Azure Front Door / App Gateway.

---

## Submission Checklist

- [x] Auth0-authenticated Flask app with structured logging
- [x] Repo files: `app.py`, `requirements.txt`, `.env.example`, `test-app.http`, README
- [x] Deployed to Azure App Service with `AppServiceConsoleLogs` → Log Analytics
- [x] KQL query run in Azure Monitor (user exceeded 10 accesses in 15 minutes)
- [x] Alert rule (severity 3) + Action Group email (`sopn0001@algonquinlive.com`)
- [ ] YouTube demo link added above
- [ ] Public GitHub repo URL submitted on Brightspace
