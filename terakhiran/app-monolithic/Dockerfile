FROM python:3.9-slim

WORKDIR /app

COPY . .

RUN pip install flask ecdsa

CMD ["python", "app.py"]