ARG BASE_IMAGE=node:22-alpine
FROM node:18 AS build
RUN npm ci
FROM python
FROM nginx:latest
FROM build AS final
FROM scratch
FROM ${BASE_IMAGE}
FROM python:3.8-slim
