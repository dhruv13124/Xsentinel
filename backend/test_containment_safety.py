from services.containment_safety import evaluate_containment


def check(
    name,
    source_ip,
    risk_score,
    risk_level,
    recommended,
    expected,
):
    result = evaluate_containment(
        source_ip=source_ip,
        risk_score=risk_score,
        risk_level=risk_level,
        containment_recommended=recommended,
    )

    print()
    print(name)
    print(result.to_dict())

    assert result.allowed == expected


# ---------------------------------------------------------
# 1. Missing IP
# Your held-out DoS simulation should behave like this.
# ---------------------------------------------------------

check(
    "Missing source IP",
    None,
    90,
    "CRITICAL",
    True,
    False,
)


# ---------------------------------------------------------
# 2. Loopback
# ---------------------------------------------------------

check(
    "Loopback",
    "127.0.0.1",
    95,
    "CRITICAL",
    True,
    False,
)


# ---------------------------------------------------------
# 3. Local/private IP
# ---------------------------------------------------------

check(
    "Private LAN address",
    "192.168.0.50",
    95,
    "CRITICAL",
    True,
    False,
)


# ---------------------------------------------------------
# 4. Public IP but low risk
# ---------------------------------------------------------

check(
    "Public IP but low risk",
    "8.8.8.8",
    40,
    "MODERATE",
    False,
    False,
)


# ---------------------------------------------------------
# 5. Public IP + critical
#
# IMPORTANT:
# This still does NOT actually block the address.
# ---------------------------------------------------------

check(
    "Eligible public IP",
    "8.8.8.8",
    90,
    "CRITICAL",
    True,
    True,
)


print()
print("All containment safety tests passed.")