# NetworkGuardian

> Experimental cybersecurity platform. Under active development and not ready for production.

NetworkGuardian is a Django-based security prototype that combines AI-driven monitoring, anomaly detection, encrypted credential management, notification workflows, and automated incident response.

## Project status

- Core Django architecture is implemented.
- AI and decision modules are part of the current prototype.
- Monitoring, alerting, and response workflows are under active development.
- This repository is intended for testing, experimentation, and iterative improvement.

## Key features

- Network monitoring and anomaly detection
- AI-assisted risk evaluation with automated decision support
- WhatsApp alerting for high-risk incidents
- Encrypted snapshot and credential handling
- Worker-based background orchestration
- Modular Django app structure for extensibility

## Repository modules

- `dashboard_api` — web dashboard, user profile and system control views
- `network_monitor` — monitoring, firewall logic, and network data collection
- `anomaly_detector` — anomaly detection models and inference utilities
- `alerting` — alert processing, notification pipeline, and secure storage
- `decision_engine` — risk scoring, decision logic, and LLM-assisted response generation
- `edge_agent` — edge-side monitoring helpers, encryption, and device interaction
- `gardianIA` — Django project settings, URL routing, worker orchestration

## Prerequisites

- Windows environment (project is currently configured for Windows paths)
- Python 3.12+ virtual environment
- Git for repository management
- Reliable internet access for dependency installation

## Installation

From the repository root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```


## Setup

1. Activate the virtual environment:

```powershell
.venv\Scripts\Activate.ps1
```

2. Apply database migrations:

```powershell
python manage.py migrate
```

3. Create a superuser if needed:

```powershell
python manage.py createsuperuser
```

## Run the application

Start the Django development server:

```powershell
python manage.py runserver
```

## Worker and decision execution

- The `gardianIA.worker` module contains worker orchestration logic.
- The `decision_engine` app evaluates risk and can trigger WhatsApp alerts and automated actions.
- High-risk decisions are currently handled by `risk_score >= 0.8` logic in `decision_engine/decision.py`.

## Security and usage caution

- This project is not production hardened.
- Do not expose this installation to public networks without security review.
- Sensitive secrets should be managed securely, not committed to source control.

## Recommended next steps

- Review `gardianIA/settings.py` and configure any required environment-specific settings.
- Validate the WhatsApp integration before using it with real phone numbers.
- Test the decision workflow in a controlled environment.

## Note

- The Backend Architecture , AI Components and Models Developed by Ayoub Ardem.
- Cybersecurity features, cryptography, firewall, and worker automation Developed by AI.
- Use this repository for experimentation and feature development.
