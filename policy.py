import time
ROLES = ("Student", "Researcher", "Admin")
DEVICES = ("Compliant", "Non-compliant", "Unknown")
NETWORKS = ("Campus", "Home", "Public Wi-Fi", "Unrecognized")
RESOURCES = {
    "course": {
        "name": "Course library",
        "description": "Course notes and academic materials",
        "classification": "Internal",
        "roles": ROLES,
        "mfa": False,
        "content": "Fictional course notes: Week 1 – Zero Trust architecture; Week 2 – access control; Week 3 – security testing."
    },
    "research": {
        "name": "Research repository",
        "description": "Restricted research datasets",
        "classification": "Restricted",
        "roles": ("Researcher", "Admin"),
        "mfa": True,
        "content": "Fictional research dataset TG-101. Topic: Continuous authorization. No real or confidential data is present."
    },
    "admin": {
        "name": "Administration console",
        "description": "Sensitive example configuration",
        "classification": "Confidential",
        "roles": ("Admin",),
        "mfa": True,
        "content": "Fictional administration configuration: default deny enabled; continuous authorization enabled."
    }
}
def session_valid(lab):
    return bool(lab["active"] and lab["role"] in ROLES
                and time.time() < lab["expires"])

def effective_risk(lab):
    network_risk = {"Public Wi-Fi": 15, "Unrecognized": 25}
    return min(100, lab["risk"] + network_risk.get(lab["network"], 0))

def decide(lab, policy):
    """Deny by default. Evaluate every protected request independently."""
    risk = effective_risk(lab)
    checks = [
        ("Session", session_valid(lab), "Session must be active and unexpired."),
        ("Role", bool(policy and policy["enabled"] and
                      lab["role"] in policy["roles"].split(",")),
         "Role must be permitted by the resource policy."),
        ("Device", lab["device"] == "Compliant", "Device must be compliant."),
        ("Risk", risk < lab["deny_at"], f"Effective risk: {risk}/100."),
    ]
    for name, passed, detail in checks:
        if not passed:
            return {"outcome": "DENY", "reason": f"{name}: {detail}", "checks": checks}
    needs_mfa = risk >= lab["step_at"] or bool(policy["mfa"])
    checks.append(("Step-up verification", not needs_mfa or bool(lab["mfa"]),
                   "Simulated additional verification"))
    if needs_mfa and not lab["mfa"]:
        return {"outcome": "STEP_UP", "reason": "Additional verification required.", "checks": checks}
    return {"outcome": "PERMIT", "reason": "All policy conditions are satisfied.", "checks": checks}

def can_manage(lab):
    return (session_valid(lab) and lab["role"] == "Admin"
            and lab["device"] == "Compliant"
            and effective_risk(lab) < lab["deny_at"]
            and (effective_risk(lab) < lab["step_at"] or lab["mfa"]))