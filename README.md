# Mini SIEM

A small security monitoring tool that reads SSH logs, detects suspicious logins and shows them on a web dashboard.

![Dashboard](docs/dashboard.png)

## Features
- Detects brute force attacks (5 failed logins within 1 minute)
- Flags a possible compromise (successful login after 5+ failures)
- Stores brute force alerts in SQLite
- Escapes log data to help prevent XSS
- Includes unit tests

## How it works
```mermaid
flowchart LR
    A[auth.log] --> B[Parser] --> C[Detector]
    C --> D[(SQLite)] --> E[Dashboard]
    C --> E
```

## Run it
```
py -m pip install -r requirements.txt
py -m uvicorn app:app --app-dir src --reload
```
Then open http://127.0.0.1:8000

## Tests
```
py -m unittest discover tests -v
```

## Limitations
This is a learning project that uses sample logs. It does not monitor logs in real time.

## Roadmap
- Docker support
- Real-time monitoring