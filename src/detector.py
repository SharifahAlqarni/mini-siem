from datetime import datetime, timedelta
from pathlib import Path

from parser import parse_log

MAX_ATTEMPTS = 5
WINDOW = timedelta(minutes=1)


def detect_brute_force(events):
    times_by_ip = {}
    for event in events:
        time = datetime.strptime("2027 " + event["time"], "%Y %b %d %H:%M:%S")
        times_by_ip.setdefault(event["ip"], []).append(time)

    alerts = []
    for ip, times in times_by_ip.items():
        times.sort()
        for i in range(len(times) - MAX_ATTEMPTS + 1):
            start = times[i]
            end = times[i + MAX_ATTEMPTS - 1]
            if end - start <= WINDOW:
                alerts.append({"ip": ip, "start": start, "end": end})
                break
    return alerts


if __name__ == "__main__":
    log_file = Path(__file__).parent.parent / "sample_logs" / "auth.log"
    for alert in detect_brute_force(parse_log(log_file)):
        print(f"ALERT: {alert['ip']} | {alert['start']:%H:%M:%S} - {alert['end']:%H:%M:%S}")