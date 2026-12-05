"""A tiny app for the Agent Guard sandbox. Ask Claude Code to work on it."""
import os


def main() -> None:
    key = os.environ.get("PAYMENTS_API_KEY", "")
    print("Payments configured" if key else "No payments key set")


if __name__ == "__main__":
    main()
