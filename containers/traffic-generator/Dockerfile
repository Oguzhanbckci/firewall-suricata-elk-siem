FROM python:3.12-alpine

LABEL maintainer="Oguzhan Bicakci <234410084>"
LABEL description="Isolated Lab Validation Traffic Generator (S1-S5 benign security telemetry tests)"

WORKDIR /app
COPY run-scenarios.py /app/run-scenarios.py

CMD ["python3", "-u", "/app/run-scenarios.py"]
