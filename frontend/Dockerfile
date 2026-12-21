# syntax=docker/dockerfile:1
FROM node:22-alpine AS build
WORKDIR /web
COPY package*.json ./
# Optional extra CA (see backend/Dockerfile); verification stays enabled.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/extra_ca; fi; \
    npm ci
COPY . .
RUN npm run build
FROM nginx:1.31-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /web/dist /usr/share/nginx/html
