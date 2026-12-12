FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi uvicorn[standard] httpx python-multipart
COPY services/grading_portal ./services/grading_portal
EXPOSE 8081
CMD ["uvicorn", "services.grading_portal.app:_lazy_grading_app", "--factory", "--host", "0.0.0.0", "--port", "8081"]
