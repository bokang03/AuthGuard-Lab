FROM python:3.12-alpine
RUN adduser -D app && mkdir -p /app/logs && chown app /app/logs
USER app
WORKDIR /app
COPY sink.py .
EXPOSE 1389
CMD ["python", "-u", "sink.py"]
