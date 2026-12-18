FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 TERM=xterm-256color PYTHONIOENCODING=utf-8 LANG=C.UTF-8
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ /app/app/
COPY db/schema.sql /app/db/schema.sql
ENV SCHEMA_FILE=/app/db/schema.sql
CMD ["python", "app/main.py"]
