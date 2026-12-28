
from detection_ai_report import analyse_event


# ==================================================
# SENTINELAI - DETECTION RULE TESTER
# Tests all six detection rules using simulated events
# ==================================================


tests = [
    {
        "name": "Failed Windows Login",
        "expected": "Failed Windows Login",
        "event": {
            "event_code": "4625",
            "source": "Security",
            "message": "An account failed to log on.",
            "event_data": {}
        }
    },

    {
        "name": "Suspicious PowerShell",
        "expected": "Suspicious PowerShell Activity",
        "event": {
            "event_code": "4104",
            "source": "Microsoft-Windows-PowerShell/Operational",
            "message": "powershell.exe -EncodedCommand TEST",
            "event_data": {}
        }
    },

    {
        "name": "UAC Bypass",
        "expected": "Possible UAC Bypass Activity",
        "event": {
            "event_code": "13",
            "source": "Microsoft-Windows-Sysmon/Operational",
            "message": "Registry value DelegateExecute fodhelper detected.",
            "event_data": {}
        }
    },

    {
        "name": "Credential Access",
        "expected": "Suspicious LSASS Process Access",
        "event": {
            "event_code": "10",
            "source": "Microsoft-Windows-Sysmon/Operational",
            "message": "TargetImage C:\\Windows\\System32\\lsass.exe",
            "event_data": {}
        }
    },

    {
        "name": "Privilege Escalation",
        "expected": "User Added to Privileged Group",
        "event": {
            "event_code": "4728",
            "source": "Security",
            "message": "A member was added to a security-enabled global group.",
            "event_data": {}
        }
    },

    {
        "name": "Remote Access Activity",
        "expected": "Remote Access Software Activity",
        "event": {
            "event_code": "1",
            "source": "Microsoft-Windows-Sysmon/Operational",
            "message": "Process created: AnyDesk.exe",
            "event_data": {}
        }
    }
]


def run_tests():

    passed = 0
    failed = 0

    print("\n========================================")
    print("       SENTINELAI DETECTION TEST")
    print("========================================\n")

    for test in tests:

        findings = analyse_event(test["event"])

        detected_titles = [
            finding.get("title")
            for finding in findings
        ]

        if test["expected"] in detected_titles:

            print(f"[PASS] {test['name']}")
            passed += 1

        else:

            print(f"[FAIL] {test['name']}")
            print(f"       Expected: {test['expected']}")
            print(f"       Detected: {detected_titles}")

            failed += 1

    print("\n========================================")
    print("              TEST RESULTS")
    print("========================================")

    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(f"Total:  {len(tests)}")

    if failed == 0:
        print("\nAll six detection tests passed!")
    else:
        print("\nSome detection rules need attention.")

    print("========================================\n")


if __name__ == "__main__":
    run_tests()
