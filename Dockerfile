FROM python:3.14-slim
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY security02 security02
COPY tests tests
COPY pytest.ini .
ENTRYPOINT ["python", "-m", "security02"]
