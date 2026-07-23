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

Follow these exact steps to make sure your system works perfectly:

### Step 1: Download the Official File
1. Open your web browser.
2. Go **only** to the official website: [https://npcap.com](https://npcap.com).
3. Look for the **"Downloading and Installing Npcap"** section.
4. Click on the link for the latest **Npcap installer** (e.g., `npcap-1.80.exe` or a newer version) to download it.

### Step 2: Run the Installer (Important Option)
1. Locate the downloaded `.exe` file on your laptop and double-click it.
2. Click **I Agree** on the license terms.
3. When you reach the **Installation Options** page, you **MUST check this box**:
   * `[✓] Install Npcap in WinPcap API-compatible Mode`
   *(If you skip this, the system still won't be able to find the driver!)*
4. Click **Install** and wait for it to finish.

### Step 3: Restart Your Tools
1. Completely **close** your code editor (VS Code, PyCharm, etc.) or Command Prompt.
2. Reopen your project.
3. Run your script again.


### From the repository root:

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

1. add file `.env`  for each app before running Django development server:
   [.env_example](https://github.com/AyoubArdem/NetGuardian-AI/blob/main/.env_example)

2. start the Django development server:

```powershell
python manage.py runserver
```
<img src="./image/UIPage.png"></img>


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
- Cybersecurity features, cryptography, firewall,UI Page, and worker automation Developed by AI using Prompt Engineering.
- Use this repository for experimentation and feature development.
