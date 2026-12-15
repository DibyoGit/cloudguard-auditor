FROM node:latest
ENV DB_PASSWORD=SuperSecret123
ARG NPM_TOKEN
RUN apt-get update && apt-get install -y curl sudo
RUN curl -fsSL https://example.com/install.sh | bash
ADD app.js /app/app.js
ADD https://example.com/config.tar.gz /tmp/
RUN chmod -R 777 /app
EXPOSE 22 8080
WORKDIR /app
CMD ["node", "app.js"]
