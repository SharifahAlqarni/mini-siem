import re
from pathlib import Path

PATTERN = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s[\d:]+).*Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)


def parse_log(path):
    """Read a log file and return the failed login attempts."""    
    events = []
    with open(path, encoding="utf-8") as file:
        for line in file:
            match = PATTERN.search(line)
            if match:
                events.append(match.groupdict())
    return events

SUCCESS_PATTERN = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s[\d:]+).*Accepted \S+ for "
    r"(?P<user>\S+) from (?P<ip>\S+)"
)


def parse_success(path):
    with open(path, encoding="utf-8") as file:
        matches = [SUCCESS_PATTERN.search(line) for line in file]
    return [m.groupdict() for m in matches if m]

if __name__ == "__main__":
    log_file = Path(__file__).parent.parent / "sample_logs" / "auth.log"
    events = parse_log(log_file)
    for event in events:
        print(event)
    print("Failed attempts:", len(events))