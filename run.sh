#!/usr/bin/env bash
# Запуск проекта: БД в Docker -> проверка -> симулятор
set -e
cd "$(dirname "$0")"
echo "[1/3] Запуск PostgreSQL в Docker..."
docker compose up -d --wait db
echo "[2/3] Проверка БД..."
docker compose run --rm app python app/main.py --check
echo "[3/3] Запуск симулятора..."
docker compose run --rm app
