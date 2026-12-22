FROM nginx:1.27-alpine

LABEL maintainer="Oguzhan Bicakci <234410084>"
LABEL description="Bilingual (TR/EN) Interactive Firewall + Suricata + ELK Packet & SIEM Simulation"

COPY index.html /usr/share/nginx/html/index.html
COPY styles.css /usr/share/nginx/html/styles.css
COPY app.js /usr/share/nginx/html/app.js

EXPOSE 80
