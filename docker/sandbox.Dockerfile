FROM nginx:alpine
COPY sandbox/sites /usr/share/nginx/html
EXPOSE 80
