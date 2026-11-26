import time

from services.pf_firewall import PFFirewallAdapter


TEST_IP = "203.0.113.10"
TTL_SECONDS = 20


def main():
    firewall = PFFirewallAdapter()

    print("\n==========================================")
    print("       XSENTINEL PF BLOCKING DEMO")
    print("==========================================")

    # --------------------------------------------------------
    # 1. Show firewall readiness
    # --------------------------------------------------------

    print("\n[1] XSentinel firewall status")

    status = firewall.status()

    print("Adapter mode       :", status.get("adapter_mode"))
    print("Execution allowed  :", status.get("execution_allowed"))
    print("PF enabled         :", status.get("pf_enabled"))

    if status.get("adapter_mode") != "ENFORCE":
        print("\nERROR: XSentinel is not in ENFORCE mode.")
        print("Check FIREWALL_BLOCKING_ENABLED.")
        return

    if not status.get("execution_allowed"):
        print("\nERROR: Real firewall execution is not allowed.")
        print("Run this script using sudo.")
        return

    if not status.get("pf_enabled"):
        print("\nERROR: macOS PF is not enabled.")
        return

    # --------------------------------------------------------
    # 2. Check initial state
    # --------------------------------------------------------

    print("\n[2] Checking initial PF state")

    initially_blocked = firewall.is_blocked(TEST_IP)

    print("Target IP          :", TEST_IP)
    print("Initially blocked  :", initially_blocked)

    if initially_blocked:
        print("\nTarget is already blocked.")
        print("Releasing it before the demonstration...")

        cleanup = firewall.execute_release(TEST_IP)

        print("Cleanup result     :", cleanup)

        if firewall.is_blocked(TEST_IP):
            print("\nERROR: Could not clean initial PF state.")
            return

    # --------------------------------------------------------
    # 3. Execute REAL block
    # --------------------------------------------------------

    print("\n[3] Requesting XSentinel containment")
    print("Target IP          :", TEST_IP)
    print("TTL                :", TTL_SECONDS, "seconds")

    block_result = firewall.execute_block(
        ip_address=TEST_IP,
        duration_seconds=TTL_SECONDS,
    )

    print("\nBlock result:")
    print(block_result)

    blocked = firewall.is_blocked(TEST_IP)

    print("\nPF verification")
    print("Blocked            :", blocked)

    if not block_result.get("executed"):
        print("\nERROR: PF block command was not executed.")
        return

    if not block_result.get("blocked"):
        print("\nERROR: XSentinel did not verify the block.")
        return

    if not blocked:
        print("\nERROR: Target is not present in PF.")
        return

    print("\n==========================================")
    print("STATUS: BLOCKED")
    print(TEST_IP, "is now present in XSentinel's PF table.")
    print("==========================================")

    # --------------------------------------------------------
    # 4. TTL countdown
    # --------------------------------------------------------

    print("\nTemporary containment TTL started.")

    for remaining in range(TTL_SECONDS, 0, -1):
        print(
            f"Automatic release in {remaining} second(s)...",
            flush=True,
        )
        time.sleep(1)

    # --------------------------------------------------------
    # 5. Execute REAL release
    # --------------------------------------------------------

    print("\n[4] TTL expired")
    print("Requesting XSentinel PF release...")

    release_result = firewall.execute_release(TEST_IP)

    print("\nRelease result:")
    print(release_result)

    still_blocked = firewall.is_blocked(TEST_IP)

    print("\nPF verification")
    print("Still blocked      :", still_blocked)

    if not release_result.get("executed"):
        print("\nERROR: PF release command was not executed.")
        return

    if still_blocked:
        print("\nERROR: Target is still present in PF.")
        return

    # --------------------------------------------------------
    # 6. Final result
    # --------------------------------------------------------

    print("\n==========================================")
    print("STATUS: EXPIRED / RELEASED")
    print(TEST_IP, "has been removed from the PF table.")
    print("==========================================")

    print("\nXSENTINEL REAL PF DEMO COMPLETED SUCCESSFULLY")


if __name__ == "__main__":
    main()
