# NetworkGuardian

> Note: This system is currently under test and development. It is not ready for production use.

NetworkGuardian is an experimental cybersecurity platform that combines AI-driven monitoring, backend architecture, encryption, firewall logic, and a worker-based automation pipeline. The project is being developed in stages, with Ayoub contributing the initial backend architecture and AI foundation, while the remaining cybersecurity features are being expanded around cryptography, firewall protections, and the monitoring worker.

## Project status

- Backend architecture and initial AI components: approximately 50%
- Cybersecurity features, cryptography, firewall, and worker automation: approximately 50%
- Current state: active development and testing

## Overview

NetworkGuardian aims to provide:
- Network monitoring and anomaly detection
- AI-assisted decision making for suspicious activity
- Secure WhatsApp alerting and status updates
- Encrypted credential handling and secure worker execution
- Firewall and attack-response logic

## Main modules

- dashboard_api: web dashboard and system control interface
- network_monitor: network collection and firewall-related monitoring
- anomaly_detector: anomaly detection logic
- alerting: alert handling and notification pipeline
- decision_engine: decision and risk evaluation
- edge_agent: edge-side components and local monitoring helpers
- gardianIA: core Django project settings, routing, and worker orchestration

## Architecture highlights

- Django-based backend with modular app structure
- Worker-driven monitoring loop for continuous operation
- Encrypted storage for sensitive credentials
- Event-driven processing from monitoring to alerting and response

## Getting started

1. Create and activate a virtual environment
2. Install dependencies from the project requirements or setup file
3. Run database migrations
4. Start the Django development server

Example:

```bash
python manage.py migrate
python manage.py runserver
```

## Security note

This project is still being tested. Do not deploy it in a production environment without review, hardening, and additional validation.

## Contribution note

This repository is a work in progress. The current goal is to evolve the system from an experimental prototype into a more robust security platform.

