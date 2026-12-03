FROM python:3.12-slim
RUN useradd --create-home app
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir . pytest && chown -R app:app /app
USER app
CMD ["bash", "run.sh"]
