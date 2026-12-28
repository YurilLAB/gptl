"""Run the pinned RustSec audit from the Rust workspace, including yanked crates."""

import subprocess
import sys

# cargo-audit 0.23 can report index failures on stderr and still exit zero.
# Use its terminal format because JSON omits some of these diagnostics.
COMMAND = ["cargo", "audit", "--deny", "warnings", "--color", "never", "--format", "terminal"]
INCOMPLETE = (
    "couldn't check if the package is yanked",
    "couldn't update crates.io index",
    "couldn't open crates.io index",
)


def check():
    for attempt in range(1, 4):
        try:
            result = subprocess.run(
                COMMAND, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180,
            )
        except subprocess.TimeoutExpired:
            print("Dependency audit exceeded 180 seconds.", file=sys.stderr)
            return 1
        except OSError:
            print("Could not run cargo. Check the installed Rust toolchain.", file=sys.stderr)
            return 1
        output = result.stdout
        print(output, end="", flush=True)
        # A real advisory or any other failed command must fail immediately.
        if result.returncode:
            return 1
        if any(message in output for message in INCOMPLETE):
            print(f"Incomplete crates.io check on attempt {attempt} of 3.", file=sys.stderr)
            continue
        if (
            "Updating crates.io index" not in output
            or "Scanning Cargo.lock" not in output
            or any(line.lstrip().startswith("error:") for line in output.splitlines())
        ):
            print("Could not confirm a complete dependency audit.", file=sys.stderr)
            return 1
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(check())
