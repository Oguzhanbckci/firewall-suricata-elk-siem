FROM python:3.12-alpine

LABEL maintainer="Oguzhan Bicakci <234410084>"
LABEL description="Isolated DMZ Target Server (web01: HTTP 80, EICAR 68B, SSH Auth Sim, UDP 5516 Syslog)"

WORKDIR /app
COPY app.py /app/app.py

EXPOSE 80 22
CMD ["python3", "-u", "/app/app.py"]
