# 🛡️ SentinelAI

### Intelligent Security Monitoring and Threat Detection System

SentinelAI is a personal cybersecurity project developed to explore the design and implementation of a lightweight Security Operations Centre (SOC) monitoring solution.

Built with Python, Flask, FastAPI and SQLite, SentinelAI collects Windows security events, forwards endpoint telemetry to a central server, analyses incoming events using predefined detection rules and generates security reports.

The system currently implements six security detection capabilities covering failed authentication attempts, suspicious PowerShell activity, potential UAC bypass techniques, credential access indicators, privilege escalation and remote access software activity.

### Key Features
- Windows Security Event Log collection.
- Authenticated endpoint registration and API communication.
- Centralised security event processing.
- Six rule-based threat detection capabilities.
- SQLite database for event and incident storage.
- Flask-based security monitoring dashboard.
- Automated Markdown security report generation.

### Technology Stack
Python | Flask | FastAPI | SQLite | PowerShell | Windows Event Logs

### Project Objective

The objective of SentinelAI is to gain practical experience in defensive cybersecurity, endpoint monitoring, threat detection, security event analysis and SOC operations.

### Development Status

SentinelAI is an ongoing project. Future development includes improved incident management, advanced event correlation and AI-assisted security investigation using a locally hosted language model through Ollama.

**Current testing:** All six simulated detection tests passed.

*This is an educational cybersecurity project and is not currently intended for production deployment.*
