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
def detect_compromise(failures, successes):
    def to_time(event):
        return datetime.strptime("2027 " + event["time"], "%Y %b %d %H:%M:%S")

    alerts = []
    for success in successes:
        count = 0
        for fail in failures:
            gap = to_time(success) - to_time(fail)
            if fail["ip"] == success["ip"] and timedelta(0) <= gap <= timedelta(minutes=5):
                count += 1
        if count >= MAX_ATTEMPTS:
            alerts.append(success)
    return alerts

if __name__ == "__main__":
    log_file = Path(__file__).parent.parent / "sample_logs" / "auth.log"
    for alert in detect_brute_force(parse_log(log_file)):
        print(f"ALERT: {alert['ip']} | {alert['start']:%H:%M:%S} - {alert['end']:%H:%M:%S}")