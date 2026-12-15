FROM node:22.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.js /app/app.js
RUN groupadd --system app && useradd --system --gid app --no-create-home app
USER app
EXPOSE 8080
CMD ["node", "app.js"]
