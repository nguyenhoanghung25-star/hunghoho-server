FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
COPY admin.html certnew.py server.py ./
CMD ["python", "-u", "server.py"]
