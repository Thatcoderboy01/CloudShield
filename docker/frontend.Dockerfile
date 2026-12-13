FROM node:22-bookworm-slim AS build

WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

FROM nginx:1.27-alpine AS runtime

COPY --from=build /app/dist /usr/share/nginx/html
COPY frontend/deployment.example.json /usr/share/nginx/html/deployment.example.json
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 8081

STOPSIGNAL SIGTERM
