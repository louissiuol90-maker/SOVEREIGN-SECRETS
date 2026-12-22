FROM python:3.12-slim
WORKDIR /app
COPY relay.py .
ENV PORT=8080 SOVEREIGN_DB=/data/sovereign.db
RUN mkdir -p /data
EXPOSE 8080
CMD ["python3", "relay.py"]
