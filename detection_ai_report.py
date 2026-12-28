
import os
import re
import json
import logging
import requests

from pathlib import Path
from datetime import datetime, timezone

from database import (
    init_db,
    get_event_by_id,
    get_recent_events,
    get_incidents,
    get_incident_by_id,
    create_incident,
    update_incident_status,
    save_investigation,
    get_investigations
)


# =========================================================
# SENTINELAI - GROUP 6
# DETECTION ENGINE + AI + SECURITY REPORTS
# =========================================================


# 1. CONFIGURATION

BASE_DIR = Path(__file__).resolve().parent

REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(exist_ok=True)

AI_ENABLED = (
    os.environ.get("SENTINELAI_AI_ENABLED", "false").lower()
    == "true"
)

OLLAMA_URL = os.environ.get(
    "SENTINELAI_OLLAMA_URL",
    "http://127.0.0.1:11434/api/generate"
)

OLLAMA_MODEL = os.environ.get(
    "SENTINELAI_OLLAMA_MODEL",
    "qwen2.5:1.5b"
)

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger("SentinelAI.Detection")


# =========================================================
# 2. DETECTION RULES
# =========================================================

def detect_failed_logins(event):

    """
    Detect repeated failed Windows logins.
    Windows Event ID 4625 = Failed logon.
    """

    event_code = str(event["event_code"] or "")

    message = (event["message"] or "").lower()

    if event_code == "4625":

        return {
            "detected": True,
            "title": "Failed Windows Login",
            "severity": "medium",
            "description": (
                "A Windows failed login event was detected. "
                "Investigate the account, source address and "
                "whether repeated failures occurred."
            )
        }

    if "failed logon" in message or "logon failure" in message:

        return {
            "detected": True,
            "title": "Possible Failed Login",
            "severity": "medium",
            "description": (
                "The event contains evidence of a failed login."
            )
        }

    return {"detected": False}


# =========================================================
# 3. POWERSHELL DETECTION
# =========================================================

def detect_suspicious_powershell(event):

    """
    Detect potentially suspicious PowerShell indicators.

    These are indicators for investigation, not proof
    that a malicious script executed.
    """

    source = (event["source"] or "").lower()

    message = (event["message"] or "").lower()

    event_code = str(event["event_code"] or "")

    if "powershell" not in source:

        return {"detected": False}

    indicators = {

        "encoded command": [
            "-encodedcommand",
            "-enc ",
            "frombase64string"
        ],

        "hidden execution": [
            "-windowstyle hidden",
            "-w hidden",
            "windowstyle hidden"
        ],

        "download activity": [
            "downloadstring",
            "downloadfile",
            "invoke-webrequest",
            "iwr "
        ],

        "suspicious script execution": [
            "invoke-expression",
            "iex ",
            "bypass"
        ]

    }

    matched = []

    for category, patterns in indicators.items():

        for pattern in patterns:

            if pattern in message:

                matched.append(category)

                break

    if matched:

        return {
            "detected": True,
            "title": "Suspicious PowerShell Activity",
            "severity": "high",
            "description": (
                "Potentially suspicious PowerShell indicators "
                "were found: " + ", ".join(matched) +
                ". Review the full script-block content and "
                "surrounding process activity."
            )
        }

    if event_code in ["4103", "4104"]:

        return {
            "detected": False
        }

    return {"detected": False}


# =========================================================
# 4. UAC BYPASS INDICATOR DETECTION
# =========================================================

def detect_uac_bypass(event):

    """
    Look for registry and process indicators associated
    with commonly abused UAC auto-elevation mechanisms.

    Detection is based on evidence, not proof of bypass.
    """

    message = (event["message"] or "").lower()

    event_data = event["event_data"] or {}

    if isinstance(event_data, str):

        try:

            event_data = json.loads(event_data)

        except json.JSONDecodeError:

            event_data = {}

    full_text = message + " " + json.dumps(
        event_data
    ).lower()

    indicators = [

        "fodhelper",

        "computerdefaults",

        "eventvwr",

        "ms-settings\\shell\\open\\command",

        "mscfile\\shell\\open\\command",

        "delegateexecute",

        "sdclt"

    ]

    matched = [

        item for item in indicators

        if item in full_text

    ]

    if matched:

        return {
            "detected": True,
            "title": "Possible UAC Bypass Activity",
            "severity": "high",
            "description": (
                "The event contains registry or process "
                "indicators associated with UAC auto-elevation "
                "abuse: " + ", ".join(matched) +
                ". Verify the process tree, registry changes "
                "and execution context."
            )
        }

    return {"detected": False}


# =========================================================
# 5. CREDENTIAL ACCESS DETECTION
# =========================================================

def detect_credential_access(event):

    """
    Detect possible credential-access activity.

    The engine does not retrieve, extract or store passwords.
    """

    message = (event["message"] or "").lower()

    event_code = str(event["event_code"] or "")

    event_data = event["event_data"] or {}

    if isinstance(event_data, str):

        try:

            event_data = json.loads(event_data)

        except json.JSONDecodeError:

            event_data = {}

    full_text = message + " " + json.dumps(
        event_data
    ).lower()

    # Sysmon Event ID 10 = Process Access.
    # LSASS access requires contextual investigation.

    if event_code == "10" and "lsass.exe" in full_text:

        return {
            "detected": True,
            "title": "Suspicious LSASS Process Access",
            "severity": "high",
            "description": (
                "A process-access event references LSASS. "
                "This may be legitimate system activity or "
                "possible credential-access behaviour. "
                "Investigate the source process and access details."
            )
        }

    indicators = [

        "sekurlsa",

        "comsvcs.dll",

        "lsass dump",

        "minidump"

    ]

    matched = [

        item for item in indicators

        if item in full_text

    ]

    if matched:

        return {
            "detected": True,
            "title": "Possible Credential Theft Indicator",
            "severity": "high",
            "description": (
                "Potential credential-access indicators "
                "were found: " + ", ".join(matched) +
                ". Investigate the process and its origin."
            )
        }

    return {"detected": False}


# =========================================================
# 6. PRIVILEGE ESCALATION DETECTION
# =========================================================

def detect_privilege_escalation(event):

    """
    Detect events related to privileged account activity.
    """

    event_code = str(event["event_code"] or "")

    message = (event["message"] or "").lower()

    if event_code == "4672":

        return {
            "detected": True,
            "title": "Special Privileges Assigned",
            "severity": "medium",
            "description": (
                "Windows recorded a logon with special privileges. "
                "This can be normal administrative activity. "
                "Check the account and logon context."
            )
        }

    if event_code in ["4728", "4732"]:

        return {
            "detected": True,
            "title": "User Added to Privileged Group",
            "severity": "high",
            "description": (
                "A user was added to a security-enabled group. "
                "Verify whether the change was authorised."
            )
        }

    if event_code == "4720":

        return {
            "detected": True,
            "title": "New Windows User Account",
            "severity": "medium",
            "description": (
                "A new Windows user account was created. "
                "Confirm that the account creation was authorised."
            )
        }

    if "privilege escalation" in message:

        return {
            "detected": True,
            "title": "Possible Privilege Escalation",
            "severity": "high",
            "description": (
                "The event contains a privilege escalation indicator."
            )
        }

    return {"detected": False}


# =========================================================
# 7. REMOTE ACCESS SOFTWARE DETECTION
# =========================================================

def detect_remote_access_activity(event):

    """
    Detect potentially suspicious remote-access software activity.

    ScreenConnect and other remote support tools are legitimate.
    Their presence alone is not proof of malicious activity.
    """

    message = (event["message"] or "").lower()

    event_data = event["event_data"] or {}

    if isinstance(event_data, str):

        try:

            event_data = json.loads(event_data)

        except json.JSONDecodeError:

            event_data = {}

    full_text = message + " " + json.dumps(
        event_data
    ).lower()

    indicators = [

        "screenconnect",

        "connectwise control",

        "anydesk",

        "teamviewer",

        "rustdesk"

    ]

    matched = [

        item for item in indicators

        if item in full_text

    ]

    if matched:

        return {
            "detected": True,
            "title": "Remote Access Software Activity",
            "severity": "medium",
            "description": (
                "Remote-access software indicators were found: "
                + ", ".join(matched) +
                ". Confirm whether the software is approved, "
                "who initiated the session and whether the "
                "connection was expected."
            )
        }

    return {"detected": False}


# =========================================================
# 8. RUN ALL DETECTION RULES
# =========================================================

def analyse_event(event):

    rules = [

        detect_failed_logins,

        detect_suspicious_powershell,

        detect_uac_bypass,

        detect_credential_access,

        detect_privilege_escalation,

        detect_remote_access_activity

    ]

    findings = []

    for rule in rules:

        try:

            result = rule(event)

            if result.get("detected"):

                findings.append(result)

        except Exception:

            logger.exception(
                "A detection rule failed: %s",
                rule.__name__
            )

    return findings


# =========================================================
# 9. CREATE INCIDENTS FROM DETECTIONS
# =========================================================

def create_incidents_from_findings(event_id, findings):

    created_incidents = []

    existing_incidents = get_incidents()

    for finding in findings:

        # Avoid creating the same rule incident twice
        # for the same event.

        duplicate = any(

            incident["event_id"] == event_id

            and incident["title"] == finding["title"]

            for incident in existing_incidents

        )

        if duplicate:

            continue

        incident_id = create_incident(

            title=finding["title"],

            description=finding["description"],

            severity=finding["severity"],

            event_id=event_id

        )

        created_incidents.append(incident_id)

    return created_incidents


# =========================================================
# 10. OPTIONAL OLLAMA AI INVESTIGATION
# =========================================================

def investigate_with_ai(event, findings):

    """
    Ask a locally running Ollama model to explain
    the event and detection evidence.

    AI is advisory only. It cannot execute response actions.
    """

    if not AI_ENABLED:

        return None

    if not findings:

        return None

    prompt = f"""
You are SentinelAI, a defensive cybersecurity investigation assistant.

Analyse the following Windows security event and detection findings.

Your responsibilities:

1. Explain what happened.
2. Explain why the event was flagged.
3. Identify what evidence is available.
4. Explain possible false positives.
5. Recommend safe investigation steps.
6. Suggest defensive remediation where appropriate.

Important rules:

- Do not assume an attack is confirmed.
- Do not invent evidence.
- Distinguish facts from possibilities.
- Never request passwords or secret credentials.
- Do not provide credential theft instructions.
- Do not execute commands or response actions.
- A human analyst must approve any remediation.

EVENT:
{json.dumps(dict(event), indent=2, default=str)}

DETECTION FINDINGS:
{json.dumps(findings, indent=2)}

Return a clear investigation in plain English.
"""

    try:

        response = requests.post(

            OLLAMA_URL,

            json={

                "model": OLLAMA_MODEL,

                "prompt": prompt,

                "stream": False,

                "options": {

                    "temperature": 0.2

                }

            },

            timeout=180

        )

        response.raise_for_status()

        result = response.json()

        investigation = result.get(
            "response",
            "AI returned no investigation."
        )

        return {

            "provider": "Ollama",

            "investigation": investigation,

            "recommendation": (
                "Review the AI explanation and verify "
                "its conclusions against the original logs."
            )

        }

    except requests.RequestException:

        logger.exception("Ollama investigation failed.")

        return None

    except (ValueError, TypeError):

        logger.exception("Invalid Ollama response.")

        return None


# =========================================================
# 11. PROCESS ONE EVENT
# =========================================================

def process_event(event_id):

    """
    Main function called by Group 4.

    It retrieves the stored event, runs detection,
    creates incidents and optionally asks AI to investigate.
    """

    event = get_event_by_id(event_id)

    if event is None:

        logger.warning(
            "Event %s was not found.",
            event_id
        )

        return None

    findings = analyse_event(event)

    if not findings:

        logger.info(
            "Event %s analysed. No detection rules matched.",
            event_id
        )

        return {

            "event_id": event_id,

            "findings": [],

            "incidents": []

        }

    incident_ids = create_incidents_from_findings(
        event_id,
        findings
    )

    ai_result = investigate_with_ai(
        event,
        findings
    )

    if ai_result:

        for incident_id in incident_ids:

            save_investigation(

                incident_id=incident_id,

                ai_provider=ai_result["provider"],

                investigation=ai_result["investigation"],

                recommendation=ai_result["recommendation"]

            )

    logger.info(
        "Event %s analysed. %s finding(s), %s incident(s).",
        event_id,
        len(findings),
        len(incident_ids)
    )

    return {

        "event_id": event_id,

        "findings": findings,

        "incidents": incident_ids

    }


# =========================================================
# 12. GENERATE SECURITY REPORT
# =========================================================

def generate_report():

    events = get_recent_events(limit=500)

    incidents = get_incidents()

    report_time = datetime.now(
        timezone.utc
    ).isoformat()

    lines = [

        "# SentinelAI Security Report",

        "",

        f"Generated: {report_time}",

        "",

        "## Executive Summary",

        "",

        f"- Events reviewed: {len(events)}",

        f"- Incidents recorded: {len(incidents)}",

        "",

        "## Incident Summary",

        ""

    ]

    if not incidents:

        lines.append("No incidents have been recorded.")

    for incident in incidents:

        lines.extend([

            f"### Incident #{incident['id']}: {incident['title']}",

            "",

            f"- Severity: {incident['severity']}",

            f"- Status: {incident['status']}",

            f"- Related event ID: {incident['event_id']}",

            f"- Created: {incident['created_at']}",

            "",

            incident["description"] or "No description available.",

            ""

        ])

        investigations = get_investigations(
            incident["id"]
        )

        for investigation in investigations:

            lines.extend([

                "**AI Investigation**",

                "",

                f"Provider: {investigation['ai_provider']}",

                "",

                investigation["investigation"] or "",

                "",

                "**Recommendation**",

                "",

                investigation["recommendation"] or "",

                ""

            ])

    lines.extend([

        "## Recent Security Events",

        ""

    ])

    for event in events:

        lines.extend([

            f"### Event #{event['id']}",

            "",

            f"- Computer: {event['computer_name']}",

            f"- Event type: {event['event_type']}",

            f"- Event code: {event['event_code']}",

            f"- Severity: {event['severity']}",

            f"- Source: {event['source']}",

            f"- Time: {event['event_time']}",

            "",

            event["message"] or "No event message.",

            ""

        ])

    lines.extend([

        "---",

        "End of SentinelAI Security Report."

    ])

    filename = (
        "SentinelAI_Report_"
        + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        + ".md"
    )

    report_path = REPORT_DIR / filename

    report_path.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    logger.info(
        "Security report generated: %s",
        report_path
    )

    return report_path


# =========================================================
# 13. TEST DETECTION ENGINE
# =========================================================

def run_detection_test():

    test_event = {

        "event_code": "4625",

        "event_type": "WindowsEvent",

        "source": "Security",

        "message": "An account failed to log on.",

        "event_data": {}

    }

    findings = analyse_event(test_event)

    print("\nSENTINELAI DETECTION TEST")

    print("=========================")

    if findings:

        for finding in findings:

            print("\nDetection:", finding["title"])

            print("Severity:", finding["severity"])

            print("Description:", finding["description"])

    else:

        print("No detections found.")


# =========================================================
# 14. COMMAND LINE CONTROLS
# =========================================================

if __name__ == "__main__":

    import argparse

    parser = argparse.ArgumentParser(
        description="SentinelAI Detection and Reporting"
    )

    parser.add_argument(
        "--test",
        action="store_true",
        help="Run a safe detection test."
    )

    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate a security report."
    )

    args = parser.parse_args()

    init_db()

    if args.test:

        run_detection_test()

    elif args.report:

        report_path = generate_report()

        print("\nReport generated:")

        print(report_path)

    else:

        print("SentinelAI Detection Engine")

        print("Use --test to test detection rules.")

        print("Use --report to generate a report.")
