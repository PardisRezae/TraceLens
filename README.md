# TraceLens

TraceLens is a small cybersecurity project that works like a basic mini-SIEM. It reads sample security logs and creates alerts from simple detection rules. The alerts are shown on a small web dashboard.

I made this to practice how security monitoring and detection logic work. It is not trying to be a full tool like Microsoft Sentinel. It just follows the same basic idea: collect events and flag activity that could be worth investigating.

## What The Project Does

- Reads sample login logs and web/cloud logs.
- Turns raw log lines into structured events.
- Loads detection rules from the `rules/` folder.
- Creates alerts for failed login attempts and suspicious web/cloud activity.
- Connects alerts to MITRE ATT&CK techniques.
- Shows the alerts in a browser dashboard.
- Can generate a simple Markdown incident report.
- Has basic unit tests for the parser and rule engine.

## Project Structure

```text
backend/
frontend/
rules/
sample-data/
tests/
scripts/
```

### `backend/`

This folder has the Python code. It handles the parser and most of the detection/report code.

### `frontend/`

This folder has the dashboard. It runs in the browser and shows alerts with basic event details.

### `rules/`

This folder has the detection rules. Each rule describes one suspicious pattern and includes a MITRE ATT&CK mapping.

### `sample-data/`

This folder has fake sample logs used to test the project. The logs are not from a real system and do not contain real user data.

### `tests/`

This folder has a few unit tests to check that the parser and detection logic work correctly.

### `scripts/`

This folder has helper scripts, such as the Windows script for starting the dashboard.

## How To Run It

This project uses Python 3.10 or newer.

From the project folder, run:

```powershell
python -m backend.app
```

Then open this in a browser:

```text
http://127.0.0.1:8000
```

On Windows, this helper script can also be used:

```powershell
.\scripts\start-dashboard.ps1
```

## How To Run The Tests

```powershell
python -m unittest discover -s tests
```

## How To Generate A Report

```powershell
python -m backend.report
```

The report is created in the `generated-reports/` folder.

## Current Detection Rules

- Multiple failed SSH login attempts from the same IP address.
- A basic SQL injection pattern in a web request.
- An AWS AdministratorAccess policy being attached to a user.

## API Routes

- `GET /api/health` - checks if the backend is running
- `GET /api/events` - shows parsed events
- `GET /api/alerts` - shows generated alerts
- `GET /api/rules` - shows loaded detection rules
- `GET /api/report` - shows the Markdown incident report

## What This Project Practices

- Reading and parsing security logs.
- Writing basic detection rules.
- Understanding brute-force login attempts.
- Understanding simple web attack patterns.
- Looking at cloud security events.
- Using MITRE ATT&CK to describe attacker behavior.
- Writing tests for security-related code.
