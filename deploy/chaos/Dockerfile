FROM python:3.12-alpine

WORKDIR /app
COPY fault_upstream.py /app/fault_upstream.py

EXPOSE 8080
ENTRYPOINT ["python", "/app/fault_upstream.py"]
