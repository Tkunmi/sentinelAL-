
import os
import hashlib
import secrets
import logging

from typing import Optional, Literal, Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

import uvicorn

from database import (
    init_db,
    get_computer_by_name,
    register_computer,
    save_event,
    update_computer_status
)


# =========================================================
# SENTINELAI - GROUP 4
# API SERVER
# =========================================================


# 1. LOGGING

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger("SentinelAI.API")


# =========================================================
# 2. CREATE FASTAPI APPLICATION
# =========================================================

api = FastAPI(
    title="SentinelAI API",
    description="Security event collection API",
    version="1.0.0"
)


# =========================================================
# 3. INITIALIZE DATABASE
# =========================================================

init_db()


# =========================================================
# 4. EVENT DATA VALIDATION
# =========================================================

class EventPayload(BaseModel):

    computer_name: str = Field(
        min_length=1,
        max_length=100
    )

    event_type: str = Field(
        min_length=1,
        max_length=100
    )

    event_code: Optional[str | int] = None

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical"
    ] = "low"

    source: Optional[str] = Field(
        default=None,
        max_length=100
    )

    message: Optional[str] = Field(
        default=None,
        max_length=2000
    )

    event_data: dict[str, Any] = Field(
        default_factory=dict
    )

    event_time: Optional[str] = Field(
        default=None,
        max_length=100
    )

    model_config = {
        "extra": "forbid",
        "str_strip_whitespace": True
    }


# =========================================================
# 5. ENDPOINT TOKEN AUTHENTICATION
# =========================================================

def verify_endpoint_token(computer_name, supplied_token):

    if not supplied_token:

        return False

    computer = get_computer_by_name(computer_name)

    if computer is None:

        return False

    stored_hash = computer["token_hash"]

    supplied_hash = hashlib.sha256(
        supplied_token.encode("utf-8")
    ).hexdigest()

    return secrets.compare_digest(
        stored_hash,
        supplied_hash
    )


# =========================================================
# 6. HEALTH CHECK
# =========================================================

@api.get("/health")
def health_check():

    return {
        "status": "online",
        "application": "SentinelAI API",
        "version": "1.0.0"
    }


# =========================================================
# 7. RECEIVE SECURITY EVENTS
# =========================================================

@api.post("/api/v1/events")
def receive_event(
    payload: EventPayload,
    x_endpoint_token: Optional[str] = Header(
        default=None,
        alias="X-Endpoint-Token"
    )
):

    # -----------------------------------------------------
    # STEP 1: VERIFY ENDPOINT
    # -----------------------------------------------------

    authenticated = verify_endpoint_token(
        payload.computer_name,
        x_endpoint_token
    )

    if not authenticated:

        logger.warning(
            "Rejected unauthenticated event from endpoint: %s",
            payload.computer_name
        )

        raise HTTPException(
            status_code=401,
            detail="Invalid endpoint credentials."
        )

    # -----------------------------------------------------
    # STEP 2: FIND REGISTERED COMPUTER
    # -----------------------------------------------------

    computer = get_computer_by_name(
        payload.computer_name
    )

    if computer is None:

        raise HTTPException(
            status_code=404,
            detail="Endpoint is not registered."
        )

    computer_id = computer["id"]

    # -----------------------------------------------------
    # STEP 3: SAVE SECURITY EVENT
    # -----------------------------------------------------

    try:

        event_id = save_event(

            computer_id=computer_id,

            computer_name=payload.computer_name,

            event_type=payload.event_type,

            event_code=payload.event_code,

            severity=payload.severity,

            source=payload.source,

            message=payload.message,

            event_data=payload.event_data,

            event_time=payload.event_time

        )

    except (ValueError, TypeError) as error:

        logger.warning(
            "Invalid event received: %s",
            error
        )

        raise HTTPException(
            status_code=422,
            detail="Invalid event information."
        )

    except Exception:

        logger.exception("Could not save security event.")

        raise HTTPException(
            status_code=500,
            detail="Could not store security event."
        )

    # -----------------------------------------------------
    # STEP 4: UPDATE ENDPOINT STATUS
    # -----------------------------------------------------

    update_computer_status(
        computer_id,
        "online"
    )

    # -----------------------------------------------------
    # STEP 5: SEND EVENT TO GROUP 6 DETECTION ENGINE
    # -----------------------------------------------------

    try:

        from detection_ai_report import process_event

        process_event(event_id)

    except ImportError:

        logger.info(
            "Detection engine is not installed yet. "
            "Event %s was stored successfully.",
            event_id
        )

    except Exception:

        logger.exception(
            "Detection failed for event %s. "
            "The event remains stored.",
            event_id
        )

    # -----------------------------------------------------
    # STEP 6: RETURN RESPONSE TO AGENT
    # -----------------------------------------------------

    logger.info(
        "Event %s received from %s",
        event_id,
        payload.computer_name
    )

    return {
        "success": True,
        "message": "Security event received.",
        "event_id": event_id
    }


# =========================================================
# 8. REGISTER AN ENDPOINT
# =========================================================

def register_endpoint_from_environment():

    computer_name = os.environ.get(
        "SENTINELAI_ENDPOINT_NAME"
    )

    ip_address = os.environ.get(
        "SENTINELAI_ENDPOINT_IP",
        "127.0.0.1"
    )

    endpoint_token = os.environ.get(
        "SENTINELAI_ENDPOINT_TOKEN"
    )

    if not computer_name or not endpoint_token:

        print("Endpoint registration details are missing.")

        print("Set these environment variables first:")

        print("SENTINELAI_ENDPOINT_NAME")

        print("SENTINELAI_ENDPOINT_TOKEN")

        return False

    token_hash = hashlib.sha256(
        endpoint_token.encode("utf-8")
    ).hexdigest()

    success = register_computer(
        name=computer_name,
        ip_address=ip_address,
        token_hash=token_hash
    )

    if success:

        print("Endpoint registered successfully.")

        print("Computer:", computer_name)

        return True

    print("Endpoint registration failed.")

    return False


# =========================================================
# 9. START API SERVER
# =========================================================

if __name__ == "__main__":

    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "register":

        register_endpoint_from_environment()

    else:

        print("Starting SentinelAI API Server...")

        uvicorn.run(
            api,
            host="127.0.0.1",
            port=8000,
            log_level="info"
        )
