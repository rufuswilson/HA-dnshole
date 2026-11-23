FROM python:3.12-alpine
WORKDIR /app
COPY service.py blocklist_format.py catalog.py discovered_hagezi.json dashboard.html /app/
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/service.py"]
