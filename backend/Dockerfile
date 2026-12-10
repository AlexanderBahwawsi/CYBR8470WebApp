FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Static files are baked into the image and served by WhiteNoise.
RUN DJANGO_DEBUG=1 python manage.py collectstatic --noinput

# Run as an unprivileged user.
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser

EXPOSE 8000

# Apply migrations, load demo data when SEED_DEMO=1, then start Gunicorn.
# Hosting platforms choose the port through PORT; locally it is 8000.
CMD ["sh", "-c", "python manage.py migrate --noinput && if [ \"$SEED_DEMO\" = \"1\" ]; then python manage.py seed_demo; fi && gunicorn vulnledger.wsgi:application --bind 0.0.0.0:${PORT:-8000} --workers 2 --access-logfile -"]
