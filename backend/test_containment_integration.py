"""
XSentinel containment + PF dry-run integration tests.

This test verifies:

1. Safe inbound public endpoint can become containment-eligible.
2. Eligible containment creates a simulated temporary block.
3. Eligible containment generates a PF DRY-RUN plan.
4. Duplicate simulated blocks are prevented.
5. OUTBOUND traffic cannot reach the PF planning stage.
6. Private addresses cannot reach the PF planning stage.
7. Protected gateway cannot reach the PF planning stage.
8. Protected DNS cannot reach the PF planning stage.
9. Unresolved direction fails closed.
10. Non-critical risk fails closed.
11. Missing containment recommendation fails closed.
12. Manual simulated release works.
13. PF release planning remains DRY_RUN.
14. In-memory history records the released block.

IMPORTANT:
    This test does NOT execute pfctl.
    This test does NOT modify macOS PF.
    This test does NOT block any IP address.
"""

from services.containment_safety import (
    evaluate_containment,
)

from services.temporary_block_manager import (
    TemporaryBlockManager,
)

from services.pf_firewall import (
    PFFirewallAdapter,
)


def main():

    # ========================================================
    # SETUP
    # ========================================================

    manager = TemporaryBlockManager(
        default_duration_seconds=300
    )

    firewall = PFFirewallAdapter()


    # Public test target used only for simulation/dry-run.
    remote_ip = "8.8.8.8"

    outbound_ip = "1.1.1.1"

    gateway_ip = "192.168.0.1"

    private_ip = "192.168.0.50"

    protected_dns_ip = "9.9.9.9"


    protected_ips = {
        "127.0.0.1",
        "::1",
        "192.168.0.198",
        gateway_ip,
        protected_dns_ip,
    }


    # ========================================================
    # 1. FIREWALL ADAPTER MUST BE DRY RUN
    # ========================================================

    print(
        "\n1. VERIFY PF ADAPTER SAFETY STATE"
    )

    firewall_status = firewall.status()

    print(
        firewall_status
    )

    assert (
        firewall_status[
            "adapter_mode"
        ]
        == "DRY_RUN"
    )

    assert (
        firewall_status[
            "execution_allowed"
        ]
        is False
    )

    assert (
        firewall_status[
            "real_firewall_operations"
        ]
        is False
    )


    # ========================================================
    # 2. SAFE INBOUND PUBLIC ENDPOINT
    # ========================================================

    print(
        "\n2. EVALUATE SAFE INBOUND CONTAINMENT"
    )

    decision = evaluate_containment(
        source_ip=remote_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=True,

        connection_direction="INBOUND",

        protected_ips=protected_ips,
    )

    print(
        decision.to_dict()
    )

    assert decision.allowed is True


    # ========================================================
    # 3. CREATE SIMULATED BLOCK
    # ========================================================

    print(
        "\n3. CREATE SIMULATED BLOCK"
    )

    result = manager.create_block(
        ip_address=remote_ip,

        attack_label="DDoS",

        risk_score=95.0,

        risk_level="CRITICAL",

        reason=decision.reason,
    )

    print(
        result
    )

    assert result["created"] is True

    assert result["duplicate"] is False


    # ========================================================
    # 4. CREATE PF DRY-RUN PLAN
    # ========================================================

    print(
        "\n4. CREATE PF DRY-RUN BLOCK PLAN"
    )

    firewall_plan = firewall.plan_block(
        ip_address=remote_ip,

        duration_seconds=300,
    )

    print(
        firewall_plan
    )


    assert (
        firewall_plan[
            "action"
        ]
        == "BLOCK"
    )

    assert (
        firewall_plan[
            "target_ip"
        ]
        == remote_ip
    )

    assert (
        firewall_plan[
            "adapter_mode"
        ]
        == "DRY_RUN"
    )

    assert (
        firewall_plan[
            "execution_allowed"
        ]
        is False
    )

    assert (
        firewall_plan[
            "executed"
        ]
        is False
    )

    assert (
        firewall_plan[
            "blocked"
        ]
        is False
    )


    # ========================================================
    # 5. VERIFY ACTIVE SIMULATION
    # ========================================================

    print(
        "\n5. VERIFY ACTIVE SIMULATED CONTAINMENT"
    )

    active = manager.active_blocks()

    print(
        active
    )

    assert len(active) == 1

    assert (
        active[0]["ip_address"]
        == remote_ip
    )


    # ========================================================
    # 6. DUPLICATE PREVENTION
    # ========================================================

    print(
        "\n6. VERIFY DUPLICATE PREVENTION"
    )

    duplicate = manager.create_block(
        ip_address=remote_ip,

        attack_label="DDoS",

        risk_score=95.0,

        risk_level="CRITICAL",

        reason=decision.reason,
    )

    print(
        duplicate
    )

    assert (
        duplicate["created"]
        is False
    )

    assert (
        duplicate["duplicate"]
        is True
    )


    # ========================================================
    # 7. OUTBOUND MUST FAIL CLOSED
    # ========================================================

    print(
        "\n7. VERIFY OUTBOUND FAILS CLOSED"
    )

    outbound = evaluate_containment(
        source_ip=outbound_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=True,

        connection_direction="OUTBOUND",

        protected_ips=protected_ips,
    )

    print(
        outbound.to_dict()
    )

    assert outbound.allowed is False

    # Important:
    # firewall.plan_block() is deliberately NOT called.


    # ========================================================
    # 8. PRIVATE IP MUST FAIL CLOSED
    # ========================================================

    print(
        "\n8. VERIFY PRIVATE IP FAILS CLOSED"
    )

    private = evaluate_containment(
        source_ip=private_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=True,

        connection_direction="INBOUND",

        protected_ips=protected_ips,
    )

    print(
        private.to_dict()
    )

    assert private.allowed is False


    # ========================================================
    # 9. GATEWAY MUST FAIL CLOSED
    # ========================================================

    print(
        "\n9. VERIFY GATEWAY IS PROTECTED"
    )

    gateway = evaluate_containment(
        source_ip=gateway_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=True,

        connection_direction="INBOUND",

        protected_ips=protected_ips,
    )

    print(
        gateway.to_dict()
    )

    assert gateway.allowed is False


    # ========================================================
    # 10. DNS SERVER MUST FAIL CLOSED
    # ========================================================

    print(
        "\n10. VERIFY DNS SERVER IS PROTECTED"
    )

    dns = evaluate_containment(
        source_ip=protected_dns_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=True,

        connection_direction="INBOUND",

        protected_ips=protected_ips,
    )

    print(
        dns.to_dict()
    )

    assert dns.allowed is False


    # ========================================================
    # 11. UNRESOLVED DIRECTION MUST FAIL CLOSED
    # ========================================================

    print(
        "\n11. VERIFY UNRESOLVED DIRECTION FAILS CLOSED"
    )

    unresolved = evaluate_containment(
        source_ip=remote_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=True,

        connection_direction=None,

        protected_ips=protected_ips,
    )

    print(
        unresolved.to_dict()
    )

    assert unresolved.allowed is False


    # ========================================================
    # 12. NON-CRITICAL RISK MUST FAIL CLOSED
    # ========================================================

    print(
        "\n12. VERIFY NON-CRITICAL RISK FAILS CLOSED"
    )

    noncritical = evaluate_containment(
        source_ip=remote_ip,

        risk_score=79.0,

        risk_level="VERY HIGH",

        containment_recommended=True,

        connection_direction="INBOUND",

        protected_ips=protected_ips,
    )

    print(
        noncritical.to_dict()
    )

    assert noncritical.allowed is False


    # ========================================================
    # 13. NO RECOMMENDATION MUST FAIL CLOSED
    # ========================================================

    print(
        "\n13. VERIFY NO RECOMMENDATION FAILS CLOSED"
    )

    no_recommendation = evaluate_containment(
        source_ip=remote_ip,

        risk_score=95.0,

        risk_level="CRITICAL",

        containment_recommended=False,

        connection_direction="INBOUND",

        protected_ips=protected_ips,
    )

    print(
        no_recommendation.to_dict()
    )

    assert (
        no_recommendation.allowed
        is False
    )


    # ========================================================
    # 14. MANUAL SIMULATED RELEASE
    # ========================================================

    print(
        "\n14. MANUAL SIMULATED RELEASE"
    )

    released = manager.release_block(
        ip_address=remote_ip,

        reason=(
            "Integration test completed."
        ),
    )

    print(
        released
    )

    assert (
        released["released"]
        is True
    )

    assert (
        manager.active_blocks()
        == []
    )


    # ========================================================
    # 15. PF DRY-RUN RELEASE PLAN
    # ========================================================

    print(
        "\n15. CREATE PF DRY-RUN RELEASE PLAN"
    )

    release_plan = (
        firewall.plan_release(
            remote_ip
        )
    )

    print(
        release_plan
    )

    assert (
        release_plan[
            "action"
        ]
        == "RELEASE"
    )

    assert (
        release_plan[
            "target_ip"
        ]
        == remote_ip
    )

    assert (
        release_plan[
            "adapter_mode"
        ]
        == "DRY_RUN"
    )

    assert (
        release_plan[
            "execution_allowed"
        ]
        is False
    )

    assert (
        release_plan[
            "executed"
        ]
        is False
    )

    assert (
        release_plan[
            "blocked"
        ]
        is False
    )


    # ========================================================
    # 16. VERIFY IN-MEMORY HISTORY
    # ========================================================

    print(
        "\n16. VERIFY IN-MEMORY AUDIT HISTORY"
    )

    history = manager.history()

    print(
        history
    )

    assert len(history) == 1

    assert (
        history[0]["status"]
        == "RELEASED"
    )


    # ========================================================
    # SUCCESS
    # ========================================================

    print(
        "\n"
        "ALL CONTAINMENT + PF DRY-RUN "
        "INTEGRATION TESTS PASSED"
    )


if __name__ == "__main__":
    main()