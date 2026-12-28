
import os
import sys
import json
import time
import base64
import logging
import argparse
import subprocess
import requests

from pathlib import Path


# ============================================================
# SENTINELAI - GROUP 5
# WINDOWS SECURITY EVENT COLLECTOR
# ============================================================


# 1. CONFIGURATION

COMPUTER_NAME = (
    os.getenv("SENTINELAI_ENDPOINT_NAME")
    or os.getenv("COMPUTERNAME")
    or "UnknownComputer"
)

API_URL = os.getenv(
    "SENTINELAI_API_URL",
    "http://127.0.0.1:8000"
).rstrip("/")

ENDPOINT_TOKEN = os.getenv(
    "SENTINELAI_ENDPOINT_TOKEN"
)

POLL_INTERVAL = 30

BASE_DIR = Path(__file__).resolve().parent

STATE_FILE = BASE_DIR / "agent_state.json"


# ============================================================
# 2. LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format=(
        "%(asctime)s - SentinelAI Agent - "
        "%(levelname)s - %(message)s"
    )
)

logger = logging.getLogger("SentinelAI Agent")


# ============================================================
# 3. WINDOWS EVENT CHANNELS
# ============================================================

EVENT_CHANNELS = {

    "Security": [
        4624,
        4625,
        4634,
        4648,
        4672,
        4688,
        4697,
        4720,
        4728,
        4732,
        4740
    ],

    "Microsoft-Windows-Sysmon/Operational": [
        1,
        3,
        7,
        10,
        11,
        12,
        13,
        22
    ],

    "Microsoft-Windows-PowerShell/Operational": [
        4103,
        4104
    ]

}


# ============================================================
# 4. LOAD AGENT STATE
# ============================================================

def load_state():

    """
    Loads the last processed Windows event record
    for each event channel.
    """

    if not STATE_FILE.exists():
        return {}

    try:

        with open(
            STATE_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            state = json.load(file)

            if isinstance(state, dict):
                return state

            return {}

    except (OSError, json.JSONDecodeError) as error:

        logger.warning(
            "Could not load agent state: %s",
            error
        )

        return {}


# ============================================================
# 5. SAVE AGENT STATE
# ============================================================

def save_state(state):

    """
    Saves the last successfully forwarded record IDs.
    """

    try:

        with open(
            STATE_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                state,
                file,
                indent=4
            )

    except OSError as error:

        logger.error(
            "Could not save agent state: %s",
            error
        )


# ============================================================
# 6. COLLECT WINDOWS EVENTS
# ============================================================

def collect_windows_events(channel, event_ids):

    """
    Reads Windows Event Logs using PowerShell.

    IMPORTANT:
    Uses PowerShell EncodedCommand to avoid the
    previous argument-passing problem.

    Returns a list of event dictionaries.
    """

    try:

        # Prepare the channel name safely.
        safe_channel = channel.replace("'", "''")

        # Convert event IDs into integers.
        safe_ids = [
            int(event_id)
            for event_id in event_ids
        ]

        if not safe_ids:
            return []

        ids_string = ",".join(
            str(event_id)
            for event_id in safe_ids
        )

        # PowerShell script.
        powershell_script = f"""
$ErrorActionPreference = 'Stop'

$channel = '{safe_channel}'
$ids = @({ids_string})

try {{

    $events = @(
        Get-WinEvent -FilterHashtable @{{
            LogName = $channel
            Id = $ids
        }} -MaxEvents 50 -ErrorAction Stop |
        Select-Object `
            @{{Name='record_id'; Expression={{$_.RecordId}}}},
            @{{Name='event_id'; Expression={{$_.Id}}}},
            @{{Name='provider'; Expression={{$_.ProviderName}}}},
            @{{Name='computer'; Expression={{$_.MachineName}}}},
            @{{Name='event_time'; Expression={{
                $_.TimeCreated.ToUniversalTime().ToString('o')
            }}}},
            @{{Name='message'; Expression={{$_.Message}}}}
    )

    if ($events.Count -eq 0) {{

        Write-Output '[]'

    }}
    else {{

        ConvertTo-Json -InputObject $events -Depth 4 -Compress

    }}

}}
catch {{

    Write-Output '[]'

}}
"""

        # Encode the PowerShell script as UTF-16LE.
        encoded_script = base64.b64encode(
            powershell_script.encode("utf-16le")
        ).decode("ascii")

        # Execute PowerShell.
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                encoded_script
            ],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode != 0:

            logger.warning(
                "PowerShell failed for %s: %s",
                channel,
                result.stderr.strip()
            )

            return []

        output = result.stdout.strip()

        if not output:
            return []

        # Convert JSON output into Python objects.
        events = json.loads(output)

        # PowerShell may return one object instead of a list.
        if isinstance(events, dict):
            events = [events]

        if not isinstance(events, list):
            return []

        return events

    except subprocess.TimeoutExpired:

        logger.warning(
            "Timed out reading Windows channel: %s",
            channel
        )

        return []

    except (ValueError, json.JSONDecodeError) as error:

        logger.warning(
            "Could not process events from %s: %s",
            channel,
            error
        )

        return []

    except Exception as error:

        logger.warning(
            "Could not read channel %s: %s",
            channel,
            error
        )

        return []


# ============================================================
# 7. SEND EVENT TO SENTINELAI API
# ============================================================

def send_event(event, channel):

    """
    Sends a collected Windows event to Group 4.

    The API verifies the endpoint token before
    accepting and storing the event.
    """

    if not ENDPOINT_TOKEN:

        logger.error(
            "Endpoint token is missing. "
            "Set SENTINELAI_ENDPOINT_TOKEN."
        )

        return False

    payload = {

        "computer_name": COMPUTER_NAME,

        "event_type": "WindowsEvent",

        "event_code": str(
            event.get("event_id", "")
        ),

        "severity": "low",

        "source": channel,

        "message": event.get("message") or "",

        "event_data": event,

        "event_time": event.get("event_time")

    }

    headers = {

        "X-Endpoint-Token": ENDPOINT_TOKEN,

        "Content-Type": "application/json"

    }

    try:

        response = requests.post(
            f"{API_URL}/api/v1/events",
            json=payload,
            headers=headers,
            timeout=15
        )

        if response.status_code in (200, 201, 202):

            logger.info(
                "Event forwarded successfully. "
                "Channel: %s | Event ID: %s",
                channel,
                event.get("event_id")
            )

            return True

        logger.error(
            "API rejected event. HTTP %s: %s",
            response.status_code,
            response.text[:500]
        )

        return False

    except requests.exceptions.RequestException as error:

        logger.error(
            "Could not connect to SentinelAI API: %s",
            error
        )

        return False


# ============================================================
# 8. PROCESS ONE WINDOWS EVENT CHANNEL
# ============================================================

def process_channel(channel, event_ids, state):

    """
    Collects events from one channel, checks which
    events have already been processed and forwards
    new events to the API.
    """

    logger.info(
        "Checking Windows channel: %s",
        channel
    )

    events = collect_windows_events(
        channel,
        event_ids
    )

    if not events:

        logger.info(
            "No new events found in %s.",
            channel
        )

        return

    # Sort events from oldest to newest.
    events.sort(
        key=lambda item: int(
            item.get("record_id", 0) or 0
        )
    )

    last_record_id = int(
        state.get(channel, 0) or 0
    )

    new_events = [
        event
        for event in events
        if int(event.get("record_id", 0) or 0)
        > last_record_id
    ]

    if not new_events:

        logger.info(
            "No new events to forward in %s.",
            channel
        )

        return

    for event in new_events:

        record_id = int(
            event.get("record_id", 0) or 0
        )

        success = send_event(
            event,
            channel
        )

        if success:

            state[channel] = record_id

            save_state(state)

        else:

            logger.warning(
                "Stopping processing for %s "
                "because event forwarding failed.",
                channel
            )

            break


# ============================================================
# 9. COMPLETE COLLECTION CYCLE
# ============================================================

def collect_cycle():

    """
    Runs one complete collection cycle across
    all configured Windows Event Log channels.
    """

    logger.info(
        "Starting Windows event collection for %s",
        COMPUTER_NAME
    )

    state = load_state()

    for channel, event_ids in EVENT_CHANNELS.items():

        process_channel(
            channel,
            event_ids,
            state
        )

    logger.info(
        "Collection cycle completed."
    )


# ============================================================
# 10. MAIN AGENT
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="SentinelAI Windows Endpoint Agent"
    )

    parser.add_argument(
        "--once",
        action="store_true",
        help="Collect Windows events once and exit."
    )

    args = parser.parse_args()

    if not ENDPOINT_TOKEN:

        logger.error(
            "SENTINELAI_ENDPOINT_TOKEN is missing."
        )

        sys.exit(1)

    logger.info(
        "SentinelAI Endpoint Agent started."
    )

    logger.info(
        "Computer: %s",
        COMPUTER_NAME
    )

    logger.info(
        "API: %s",
        API_URL
    )

    if args.once:

        collect_cycle()

        return

    # Continuous collection mode.
    while True:

        try:

            collect_cycle()

            logger.info(
                "Next collection in %s seconds.",
                POLL_INTERVAL
            )

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:

            logger.info(
                "SentinelAI Agent stopped by user."
            )

            break

        except Exception:

            logger.exception(
                "Unexpected agent error."
            )

            time.sleep(POLL_INTERVAL)


# ============================================================
# 11. START AGENT
# ============================================================

if __name__ == "__main__":

    main()
