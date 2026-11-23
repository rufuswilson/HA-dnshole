FROM python:3.12-alpine
WORKDIR /app
COPY service.py catalog.py discovered_hagezi.json /app/
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/service.py"]
