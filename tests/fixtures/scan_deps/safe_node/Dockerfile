# syntax=docker/dockerfile:1
FROM node:24-alpine@sha256:2c8ee7bdf5b0e2f2a4a4b6e7c1e9a3f8d0b7c6e5d4c3b2a1f0e9d8c7b6a5f4e3 AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci --ignore-scripts
FROM build AS runner
FROM nginx:1.27-alpine
