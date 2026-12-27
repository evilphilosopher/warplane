"""Unified CLI / GUI entrypoint for WarpLane (`python -m warplane` or `WarpLane-Server.exe`)."""

import sys


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # Subcommand routing: `warplane send ...` or `warplane server ...` or `warplane gui`
    if args and args[0] == "send":
        from warplane.send import main as send_main
        return int(send_main(args[1:]) or 0)

    if args and args[0] == "server":
        from warplane.server import cli_main
        return int(cli_main(args[1:]) or 0)

    if args and args[0] == "gui":
        from warplane.gui import launch_gui
        launch_gui()
        return 0

    # If launched with no arguments as a frozen Windows executable (double-click), open GUI launcher
    is_frozen = getattr(sys, "frozen", False)
    if (not args and is_frozen) or "--gui" in args:
        try:
            from warplane.gui import launch_gui
            launch_gui()
            return 0
        except Exception as exc:
            print(f"GUI unavailable ({exc}); falling back to CLI server mode.", file=sys.stderr)
            args = [a for a in args if a != "--gui"]

    from warplane.server import cli_main
    return int(cli_main(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
