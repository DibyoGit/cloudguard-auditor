FROM node:16
WORKDIR /app
COPY . .
RUN npm install
ENV NODE_ENV=production
ENV SMTP_PASSWORD=Enquiries#2024
EXPOSE 3000
CMD ["node", "server.js"]
