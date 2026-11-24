FROM python:3.12-alpine
RUN if [ "$(uname -m)" = "armv7l" ]; then apk add --no-cache libffi openssl && apk add --no-cache --virtual .crypto-build gcc musl-dev libffi-dev openssl-dev cargo pkgconf; fi \
    && pip install --no-cache-dir cryptography==46.0.7 \
    && if [ "$(uname -m)" = "armv7l" ]; then apk del .crypto-build; fi
WORKDIR /app
COPY service.py blocklist_format.py catalog.py discovered_hagezi.json dashboard.html /app/
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/service.py"]
