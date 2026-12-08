# -------------------------------------------------
# admin-portal — React 18 + TypeScript + Vite, served by Nginx
#
# Multi-stage: build the static bundle, then serve it behind Nginx with
# /v1/ reverse-proxied to the admin API (service name `admin-api` inside
# docker-compose).
#
#   docker build -t esp/admin-portal ./admin-portal
# -------------------------------------------------

# STAGE 1: build
FROM node:20-alpine AS builder
WORKDIR /app

# Install ALL dependencies (Vite and the TypeScript toolchain are dev
# dependencies and are required for `npm run build`).
COPY package*.json ./
RUN npm ci

COPY . .
RUN npm run build

# STAGE 2: serve
FROM nginx:1.27-alpine
WORKDIR /usr/share/nginx/html

RUN rm -rf ./*

COPY --from=builder /app/dist .
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
