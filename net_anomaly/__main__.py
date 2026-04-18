# net_anomaly/__main__.py

"""Entry point for `python -m net_anomaly`."""

import sys

from net_anomaly.cli import build_parser, run


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        exit_code = run(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        exit_code = 130
    except Exception as e:
        print(f"\nFatal error: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        exit_code = 1

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
